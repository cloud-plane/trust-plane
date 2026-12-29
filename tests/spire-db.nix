# SPDX-License-Identifier: Apache-2.0
#
# The SPIRE datastore (design 8.4): three nodes with etcd and PostgreSQL under
# Patroni (`trust.spireDb`), a SPIRE server on each (`trust.spire`), and one
# OpenBao outside the cluster as their upstream CA.
#  - each node gets its certificates from `pki-etcd` and `pki-db`
#    (`trust.nodeCerts`) and keeps the keys sealed to its TPM
#  - etcd and PostgreSQL accept their own site's CA only: not the other CA, not
#    another site's, not one under the offline root (design 13.5)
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
        ./lib/restartable-tpm.nix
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
          caFile = "${creds}/db-ca.pem";
        };
        etcdTls = {
          inherit (config.trust.nodeCerts.certs.etcd) certFile keyFile;
          caFile = "${creds}/etcd-ca.pem";
        };
      };

      trust.nodeCerts = {
        enable = true;
        address = "https://bao:8200";
        caCertPath = "${pki}/root.pem";
        clientCertPath = "${creds}/node.crt";
        clientKeyPath = "${creds}/node.key";
        interval = "20s";
        certs.etcd = {
          mount = "pki-etcd";
          commonName = host;
          role = "node-${host}";
          onRenew = "${config.trust.spireDb.reloadTls}";
          units = [
            "etcd"
            "patroni"
          ];
        };
        certs.db = {
          mount = "pki-db";
          commonName = host;
          role = "node-${host}";
          onRenew = "${config.trust.spireDb.reloadTls}";
          units = [
            "etcd"
            "patroni"
          ];
        };
        certs.spire-db-client = {
          mount = "pki-db";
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
          sslRootCert = "${creds}/db-ca.pem";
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
    + (import ./lib/pki-datastore.nix { inherit pki; })
    + ''
      import base64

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

      def put(node, path, text):
          data = base64.b64encode(text.encode()).decode()
          node.succeed(f"umask 077; echo {data} | base64 -d > {path}")

      def serial(node, name="db"):
          return node.succeed(f"openssl x509 -in /run/certs/{name}.pem -noout -serial").strip()

      def served(node, port, extra="", name="db"):
          # s_client exits non-zero when the server drops the session early;
          # only the certificate it showed matters here. Empty while the listener
          # restarts for a reload, so that callers can retry.
          return node.succeed(
              f"(openssl s_client -connect {node.name}:{port} {extra} -cert /run/certs/{name}.pem"
              f" -cert_chain /run/certs/{name}.pem -key /run/certs/{name}.key"
              " </dev/null 2>/dev/null || true) | openssl x509 -noout -serial 2>/dev/null || true"
          ).strip()

      def pid(node, unit):
          return node.succeed(f"systemctl show -p MainPID --value {unit}").strip()

      start_all()

      with subtest("OpenBao issues the node certificates; keys are stored sealed"):
          bao.wait_for_unit("openbao.service")
          bao.wait_for_open_port(8200)
          unseal_key, baoctl = setup_pki_spire(bao, "bao", "node1,node2,node3")
          etcd_ca = datastore_ca(baoctl, "pki-etcd")
          db_ca = datastore_ca(baoctl, "pki-db")
          # The anchors reach the nodes as configuration, before any certificate.
          for n in members:
              n.wait_for_unit("multi-user.target")
              put(n, "${creds}/etcd-ca.pem", etcd_ca + "\n")
              put(n, "${creds}/db-ca.pem", db_ca + "\n")
          setup_datastore_access(bao, baoctl, ["node1", "node2", "node3"])
          for n in members:
              n.wait_until_succeeds(
                  "test -s /run/certs/etcd.key -a -s /run/certs/db.key"
                  " -a -s /run/certs/spire-db-client.key",
                  timeout=600,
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
              " --cacert=${creds}/etcd-ca.pem"
          )
          node1.wait_until_succeeds(
              f"{etcdctl} --cert=/run/certs/etcd.pem --key=/run/certs/etcd.key endpoint health"
          )
          node1.fail(f"{etcdctl} --command-timeout=5s endpoint health")

      with subtest("Patroni: one leader, two replicas, one synchronous"):
          for n in members:
              n.wait_for_unit("patroni.service")
          wait_cluster(node1, 2)
          # Patroni names the synchronous standby a loop after it streams.
          node1.wait_until_succeeds(
              f"{LIST} | jq -e 'any(.[]; .Role == \"Sync Standby\")'", timeout=60
          )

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
                  f" sslrootcert=${creds}/db-ca.pem sslcert={cert} sslkey={key}' -Atc 'select 1'"
              )

          other.succeed(psql("/run/certs/spire-db-client.pem", "/run/certs/spire-db-client.key"))
          other.fail(psql("${pki}/intruder.chain.pem", "/root/intruder.key"))
          other.fail(f"psql -w 'connect_timeout=10 host={first} user=spire dbname=spire sslmode=disable' -Atc 'select 1'")

      with subtest("nothing but the site's own CA is accepted"):
          here = {n.name: n for n in members}[first]
          client = [n for n in members if n.name != first][0]

          def issue(mount, role, common_name, prefix):
              got = json.loads(baoctl(
                  f"write -format=json {mount}/issue/{role} common_name={common_name}"
              ))["data"]
              put(client, f"/root/{prefix}.pem", got["certificate"] + "\n")
              put(client, f"/root/{prefix}.key", got["private_key"] + "\n")
              return (f"/root/{prefix}.pem", f"/root/{prefix}.key")

          # Another site: the same role names under its own CAs.
          for mount, role, name in [("other-etcd", f"node-{client.name}", client.name),
                                    ("other-db", "spire-db-client", "spire-server")]:
              datastore_ca(baoctl, mount)
              datastore_role(baoctl, mount, role, name)
          foreign_etcd = issue("other-etcd", f"node-{client.name}", client.name, "other-etcd")
          foreign_db = issue("other-db", "spire-db-client", "spire-server", "other-db")

          # A certificate with the right name, signed under the offline root.
          bao.succeed(
              "cd /root && openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1"
              " -nodes -keyout rooted.key -out rooted.csr -subj /CN=spire-server 2>/dev/null"
              " && printf 'extendedKeyUsage=clientAuth\nsubjectAltName=DNS:spire-server\n'"
              " > rooted.ext && openssl x509 -req -in rooted.csr -CA ${pki}/root.pem"
              " -CAkey ${pki}/root.key -set_serial 4001 -days 30 -extfile rooted.ext"
              " -out rooted.pem"
          )
          for suffix in ["pem", "key"]:
              put(client, f"/root/rooted.{suffix}", bao.succeed(f"cat /root/rooted.{suffix}"))
          rooted = ("/root/rooted.pem", "/root/rooted.key")
          transport = ("${creds}/node.crt", "${creds}/node.key")
          own_etcd = ("/run/certs/etcd.pem", "/run/certs/etcd.key")
          own_db = ("/run/certs/db.pem", "/run/certs/db.key")
          own_spire = ("/run/certs/spire-db-client.pem", "/run/certs/spire-db-client.key")

          def refused(command):
              out = client.fail(command + " 2>&1")
              assert "unknown ca" in out, out

          # etcd can reset the connection before the client reads the alert, so
          # the reason comes from its own log.
          def rejections():
              return int(here.succeed(
                  "journalctl -u etcd -o cat | grep -c 'rejected connection.*"
                  "certificate signed by unknown authority' || true"
              ))

          for port in [2379, 2380]:
              def etcd(identity):
                  cert, key = identity
                  return (f"curl -sS --http1.1 -m 10 --cacert ${creds}/etcd-ca.pem --cert {cert}"
                          f" --key {key} https://{here.name}:{port}/version")
              client.succeed(etcd(own_etcd))
              for identity in [foreign_etcd, foreign_db, own_db, own_spire, rooted, transport]:
                  before = rejections()
                  client.fail(etcd(identity))
                  here.wait_until_succeeds(
                      "test $(journalctl -u etcd -o cat | grep -c 'rejected connection.*"
                      f"certificate signed by unknown authority') -gt {before}",
                      timeout=30,
                  )

          def psql(user, db, identity):
              cert, key = identity
              return (
                  f"psql -w 'connect_timeout=10 host={here.name} user={user} dbname={db}"
                  f" sslmode=verify-full sslrootcert=${creds}/db-ca.pem sslcert={cert}"
                  f" sslkey={key}' -Atc 'select 1'"
              )

          client.succeed(psql("spire", "spire", own_spire))
          for identity in [foreign_db, rooted]:
              refused(psql("spire", "spire", identity))
          # The node's name maps to `rewinder` under either CA.
          client.succeed(psql("rewinder", "postgres", own_db))
          refused(psql("rewinder", "postgres", own_etcd))

      with subtest("Patroni's REST API takes mutual TLS under etcd's CA"):
          def rest(identity, path="patroni", method="GET"):
              credential = "--cert {} --key {}".format(*identity) if identity else ""
              return (f"curl -sSf -m 10 -X {method} --cacert ${creds}/etcd-ca.pem {credential}"
                      f" https://{here.name}:8008/{path}")

          client.succeed(rest(own_etcd))
          client.fail(f"curl -sSf -m 10 http://{here.name}:8008/patroni")
          for identity in [None, foreign_etcd, foreign_db, own_db, own_spire, rooted, transport]:
              client.fail(rest(identity))
          client.fail(rest(None, "reload", "POST"))
          # patronictl, and each member's own calls to the others.
          out = client.succeed("patronictl reload spire --force 2>&1")
          assert out.count("Reload request received") + out.count("No changes") == 3, out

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
          etcd_before = serial(node1, "etcd")
          node1.succeed("trust-node-certs renew")
          assert serial(node1) == before, "renewed a fresh certificate"
          pids = (pid(node1, "etcd"), pid(node1, "patroni"))
          node1.succeed("TRUST_CERT_RENEW_PERCENT=100 trust-node-certs renew")
          after = serial(node1)
          assert after != before
          etcd_after = serial(node1, "etcd")
          assert etcd_after != etcd_before
          assert served(node1, 2379, name="etcd") == etcd_after
          # Patroni reloads on a signal too.
          for _ in range(30):
              if served(node1, 8008, name="etcd") == etcd_after:
                  break
              node1.sleep(1)
          assert served(node1, 8008, name="etcd") == etcd_after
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
              # Nothing is due, so renewal has no reason to call OpenBao and
              # must not leave a failed unit behind (design 4.4).
              n.succeed("timeout 300 systemctl start trust-certs-renew")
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
