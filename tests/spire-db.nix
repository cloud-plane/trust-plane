# SPDX-License-Identifier: Apache-2.0
#
# The SPIRE datastore (design 8.4): three nodes with etcd and PostgreSQL under
# Patroni (`trust.spireDb`), a SPIRE server on each (`trust.spire`), and one
# OpenBao outside the cluster as their upstream CA.
#  - each node gets its certificates from `pki-infra` (`trust.nodeCerts`) and
#    keeps the keys sealed to its TPM
#  - etcd and Patroni form over mutual TLS; one leader, a synchronous standby
#  - PostgreSQL refuses a certificate that is not mapped to the role
#  - the SPIRE servers share one datastore
#  - losing the leader: a replica takes over, acknowledged entries are kept and
#    SPIRE can write again
#  - the old leader rejoins as a replica
#  - renewal reaches etcd and PostgreSQL without a restart
#  - with OpenBao down, all nodes reboot and the whole stack comes back
{ self, pkgs, ... }:
let
  names = [
    "node1"
    "node2"
    "node3"
  ];
  pki = import ./lib/pki.nix {
    inherit pkgs;
    nodes = names ++ [
      "bao"
      "intruder"
    ];
  };
  creds = "/var/lib/spire-test";

  # The test network also gives every name an IPv6 address, which the module's
  # IPv4 peer rules drop: keep names to the addresses in `nodes`.
  ipv4Hosts =
    { nodes, lib, ... }:
    {
      networking.extraHosts = lib.mkForce (
        lib.concatStrings (lib.mapAttrsToList (name: n: "${n.networking.primaryIPAddress} ${name}\n") nodes)
      );
    };

  member =
    { config, nodes, ... }:
    let
      host = config.networking.hostName;
    in
    {
      imports = [
        self.nixosModules.default
        ipv4Hosts
      ];

      virtualisation.memorySize = 1536;
      virtualisation.diskSize = 2048;
      virtualisation.tpm.enable = true;
      networking.nftables.enable = true;

      # The node identity, as the ceremony would provision it.
      systemd.tmpfiles.rules = [
        "d ${creds} 0700 root root - -"
        "C ${creds}/node.crt 0600 root root - ${pki}/${host}.chain.pem"
        "C ${creds}/node.key 0600 root root - ${pki}/${host}.key"
      ];

      trust.spireDb = {
        enable = true;
        nodes = pkgs.lib.genAttrs names (n: {
          ip = nodes.${n}.networking.primaryIPAddress;
        });
        tls = {
          inherit (config.trust.nodeCerts.certs.db) certFile keyFile;
          caFile = "${pki}/root.pem";
        };
      };

      trust.nodeCerts = {
        enable = true;
        address = "https://bao:8200";
        caCertPath = "${pki}/root.pem";
        clientCertPath = "${creds}/node.crt";
        clientKeyPath = "${creds}/node.key";
        interval = "20s";
        certs.db = {
          commonName = host;
          role = "node-${host}";
          onRenew = "${config.trust.spireDb.reloadTls}";
          units = [
            "etcd"
            "patroni"
          ];
        };
        certs.spire-db-client = {
          commonName = "spire-server";
          role = "spire-db-client";
          onRenew = "systemctl try-restart --no-block spire-server.service";
          units = [ "spire-server" ];
        };
      };

      trust.spire.server = {
        enable = true;
        database = {
          host = pkgs.lib.concatStringsSep "," names;
          sslCert = config.trust.nodeCerts.certs.spire-db-client.certFile;
          sslKey = config.trust.nodeCerts.certs.spire-db-client.keyFile;
          sslRootCert = "${pki}/root.pem";
        };
        upstream = {
          address = "https://bao:8200";
          caCertPath = "${pki}/root.pem";
          clientCertPath = "${creds}/node.crt";
          clientKeyPath = "${creds}/node.key";
        };
      };

      environment.systemPackages = [
        pkgs.jq
        pkgs.etcd
        pkgs.openssl
        config.trust.spireDb.postgresqlPackage
      ];
    };
in
pkgs.testers.runNixOSTest {
  name = "trust-spire-db";

  nodes = {
    node1 = member;
    node2 = member;
    node3 = member;

    bao = {
      imports = [
        self.nixosModules.default
        ipv4Hosts
      ];
      virtualisation.memorySize = 1024;
      trust.openbaoRoot = {
        enable = true;
        openFirewall = true;
        tls = {
          certFile = "${pki}/bao.chain.pem";
          keyFile = "${pki}/bao.key";
          caFile = "${pki}/root.pem";
        };
      };
      environment.systemPackages = [ pkgs.openssl ];
    };
  };

  testScript =
    { nodes, ... }:
    let
      serverSocket = nodes.node1.services.spire.server.settings.server.socket_path;
      domain = nodes.node1.trust.domain;
    in
    (import ./lib/pki-spire.nix { inherit pki; })
    + (import ./lib/pki-infra.nix { inherit pki; })
    + ''
      members = [node1, node2, node3]
      SOCK = "-socketPath ${serverSocket}"
      HEALTHY = f"spire-server healthcheck {SOCK}"
      LIST = "patronictl list -f json"

      def cluster(node):
          return json.loads(node.succeed(LIST))

      def leader(node):
          return [m["Member"] for m in cluster(node) if m["Role"] == "Leader"][0]

      def wait_cluster(node, replicas):
          node.wait_until_succeeds(
              f"{LIST} | jq -e '"
              '([.[] | select(.Role == "Leader" and .State == "running")] | length) == 1'
              ' and ([.[] | select(.Role != "Leader" and .State == "streaming")] | length)'
              f" == {replicas}'",
              timeout=600,
          )

      def sql(node, query, db="postgres"):
          return node.succeed(
              f"su patroni -s /bin/sh -c 'psql -h /run/patroni-pg -U postgres -d {db} -Atc \"{query}\"'"
          ).strip()

      def entry(node, name):
          node.succeed(
              f"spire-server entry create {SOCK} -selector unix:user:{name}"
              f" -parentID spiffe://${domain}/test -spiffeID spiffe://${domain}/{name}"
          )

      def entries(node):
          return node.succeed(f"spire-server entry show {SOCK}")

      def serial(node, name="db"):
          return node.succeed(f"openssl x509 -in /run/certs/{name}.pem -noout -serial").strip()

      def served(node, port, extra=""):
          # s_client exits non-zero when the server drops the session early;
          # only the certificate it showed matters here.
          return node.succeed(
              f"(openssl s_client -connect {node.name}:{port} {extra} -cert /run/certs/db.pem"
              " -cert_chain /run/certs/db.pem -key /run/certs/db.key -CAfile ${pki}/root.pem"
              " </dev/null 2>/dev/null || true) | openssl x509 -noout -serial"
          ).strip()

      def pid(node, unit):
          return node.succeed(f"systemctl show -p MainPID --value {unit}").strip()

      start_all()

      with subtest("OpenBao issues the node certificates; keys are stored sealed"):
          bao.wait_for_unit("openbao.service")
          bao.wait_for_open_port(8200)
          unseal_key, baoctl = setup_pki_spire(bao, "bao", "node1,node2,node3")
          setup_pki_infra(bao, baoctl, ["node1", "node2", "node3"])
          for n in members:
              n.wait_until_succeeds(
                  "test -s /run/certs/db.key -a -s /run/certs/spire-db-client.key", timeout=600
              )
              n.succeed("test -s /var/lib/trust/certs/db.key.cred")
              n.fail("grep -r 'PRIVATE KEY' /var/lib/trust/certs")
          # A sealed key opens on its own TPM only.
          decrypt = "systemd-creds decrypt --name=db.key"
          node1.succeed(f"{decrypt} /var/lib/trust/certs/db.key.cred >/dev/null")
          sealed = node1.succeed("base64 -w0 /var/lib/trust/certs/db.key.cred")
          node2.succeed(f"echo {sealed} | base64 -d > /root/foreign.cred")
          node2.fail(f"{decrypt} /root/foreign.cred >/dev/null")

      with subtest("etcd forms over mutual TLS"):
          for n in members:
              n.wait_for_unit("etcd.service")
          etcdctl = (
              "etcdctl --endpoints=https://node1:2379,https://node2:2379,https://node3:2379"
              " --cacert=${pki}/root.pem"
          )
          node1.wait_until_succeeds(
              f"{etcdctl} --cert=/run/certs/db.pem --key=/run/certs/db.key endpoint health"
          )
          node1.fail(f"{etcdctl} --command-timeout=5s endpoint health")

      with subtest("Patroni: one leader, two replicas, one synchronous"):
          for n in members:
              n.wait_for_unit("patroni.service")
          wait_cluster(node1, 2)
          roles = [m["Role"] for m in cluster(node1)]
          assert "Sync Standby" in roles, roles

      with subtest("the ceremony creates the SPIRE database on the leader"):
          first = leader(node1)
          primary = {n.name: n for n in members}[first]
          sql(primary, "CREATE ROLE spire LOGIN")
          sql(primary, "CREATE DATABASE spire OWNER spire")

      with subtest("only the mapped certificate opens the database"):
          other = [n for n in members if n.name != first][0]
          other.succeed("install -m 0600 ${pki}/intruder.key /root/intruder.key")

          def psql(cert, key):
              return (
                  f"psql -w 'connect_timeout=10 host={first} user=spire dbname=spire sslmode=verify-full"
                  f" sslrootcert=${pki}/root.pem sslcert={cert} sslkey={key}' -Atc 'select 1'"
              )

          other.succeed(psql("/run/certs/spire-db-client.pem", "/run/certs/spire-db-client.key"))
          other.fail(psql("${pki}/intruder.chain.pem", "/root/intruder.key"))
          other.fail(f"psql -w 'connect_timeout=10 host={first} user=spire dbname=spire sslmode=disable' -Atc 'select 1'")

      with subtest("three SPIRE servers share the datastore"):
          for n in members:
              n.wait_until_succeeds(HEALTHY, timeout=600)
          entry(node1, "before")
          assert "spiffe://${domain}/before" in entries(node2)
          assert "spiffe://${domain}/before" in entries(node3)

      with subtest("losing the leader: a replica takes over and nothing is lost"):
          old = {n.name: n for n in members}[leader(node1)]
          old.succeed("sync")
          old.crash()
          survivors = [n for n in members if n is not old]
          witness = survivors[0]
          witness.wait_until_succeeds(
              f"{LIST} | jq -e 'any(.[]; .Role == \"Leader\" and .State == \"running\""
              f" and .Member != \"{old.name}\")'",
              timeout=600,
          )
          wait_cluster(witness, 1)
          for n in survivors:
              n.wait_until_succeeds(f"spire-server entry show {SOCK} | grep -q /before", timeout=300)
          witness.wait_until_succeeds(
              f"spire-server entry create {SOCK} -selector unix:user:during"
              f" -parentID spiffe://${domain}/test -spiffeID spiffe://${domain}/during",
              timeout=300,
          )
          assert "spiffe://${domain}/during" in entries(survivors[1])

      with subtest("the old leader rejoins as a replica"):
          old.start()
          old.wait_for_unit("patroni.service")
          wait_cluster(witness, 2)
          assert leader(witness) != old.name
          replicated = "select count(*) from registered_entries"
          old.wait_until_succeeds(
              f"su patroni -s /bin/sh -c 'psql -h /run/patroni-pg -U postgres -d spire -Atc \"{replicated}\"'"
              " | grep -qx 2",
              timeout=300,
          )

      with subtest("renewal reaches etcd and PostgreSQL without a restart"):
          before = serial(node1)
          node1.succeed("trust-node-certs renew")
          assert serial(node1) == before, "renewed a fresh certificate"
          pids = (pid(node1, "etcd"), pid(node1, "patroni"))
          node1.succeed("TRUST_CERT_RENEW_PERCENT=100 trust-node-certs renew")
          after = serial(node1)
          assert after != before
          assert served(node1, 2379) == after
          # PostgreSQL reloads on a signal, a moment after `renew` returns.
          for _ in range(30):
              if served(node1, 5432, "-starttls postgres") == after:
                  break
              node1.sleep(1)
          assert served(node1, 5432, "-starttls postgres") == after
          assert (pid(node1, "etcd"), pid(node1, "patroni")) == pids
          wait_cluster(node1, 2)

      with subtest("with OpenBao down, every node reboots and the stack returns"):
          bao.succeed("sync")
          bao.crash()
          serials = [serial(n) for n in members]
          node1.fail("TRUST_CERT_RENEW_PERCENT=100 timeout 300 trust-node-certs renew")
          assert serial(node1) == serials[0]
          for n in members:
              n.succeed("sync")
          for n in members:
              n.crash()
          for n in members:
              n.start()
          for n in members:
              n.wait_for_unit("patroni.service")
          wait_cluster(node1, 2)
          for n, s in zip(members, serials):
              n.wait_until_succeeds(HEALTHY, timeout=600)
              assert serial(n) == s
          assert "spiffe://${domain}/during" in entries(node2)
          entry(node3, "offline")

      with subtest("renewal resumes when OpenBao returns"):
          bao.start()
          bao.wait_for_unit("openbao.service")
          bao.wait_for_open_port(8200)
          baoctl(f"operator unseal {unseal_key}")
          node1.wait_until_succeeds("TRUST_CERT_RENEW_PERCENT=100 trust-node-certs renew", timeout=300)
          assert serial(node1) != serials[0]
    '';
}
