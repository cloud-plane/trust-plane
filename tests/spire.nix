# SPDX-License-Identifier: Apache-2.0
#
# SPIRE under the root OpenBao (design 3.2, 4.4; assumption A9), one node:
#  - the server, from `trust.spire`, stores its data in PostgreSQL over mutual
#    TLS and gets its signing CA from the OpenBao `pki-spire` mount through the
#    `vault` UpstreamAuthority with certificate authentication
#  - an agent joins, and a workload receives an X.509 SVID that chains through
#    `pki-spire` to the offline root
#  - with a certificate OpenBao does not accept for the role, the server gets
#    no signing CA and does not come up
#
# Not covered: the Patroni cluster (`trust.spireDb`) and a production node
# attestor. The join token stands in for one.
{ self, pkgs, ... }:
let
  pki = import ./lib/pki.nix {
    inherit pkgs;
    nodes = [
      "machine"
      "spire-server" # the database client identity (pg_ident)
      "intruder"
    ];
  };
  creds = "/var/lib/spire-test";
in
pkgs.testers.runNixOSTest {
  name = "trust-spire";

  nodes.machine =
    { config, lib, ... }:
    {
      imports = [ self.nixosModules.default ];

      virtualisation.memorySize = 2048;

      trust.openbaoRoot = {
        enable = true;
        tls = {
          certFile = "${pki}/machine.chain.pem";
          keyFile = "${pki}/machine.key";
          caFile = "${pki}/root.pem";
        };
      };

      services.postgresql = {
        enable = true;
        package = pkgs.postgresql_17;
        enableTCPIP = true;
        ensureDatabases = [ "spire" ];
        ensureUsers = [
          {
            name = "spire";
            ensureDBOwnership = true;
          }
        ];
        settings = {
          ssl = true;
          ssl_cert_file = "/var/lib/pg-tls/server.chain.pem";
          ssl_key_file = "/var/lib/pg-tls/server.key";
          ssl_ca_file = "${pki}/root.pem";
        };
        authentication = lib.mkForce ''
          local all all peer
          hostssl spire spire all cert map=spire
        '';
        identMap = "spire spire-server spire";
      };
      # PostgreSQL refuses a world-readable key, as a store path would be.
      systemd.services.postgresql.serviceConfig.ExecStartPre = lib.mkBefore [
        "+${pkgs.writeShellScript "pg-tls" ''
          install -d -m 0700 -o postgres -g postgres /var/lib/pg-tls
          install -m 0600 -o postgres -g postgres ${pki}/machine.chain.pem /var/lib/pg-tls/server.chain.pem
          install -m 0600 -o postgres -g postgres ${pki}/machine.key /var/lib/pg-tls/server.key
        ''}"
      ];

      # Root-only copies, as the ceremony would provision them.
      systemd.tmpfiles.rules = [
        "d ${creds} 0700 root root - -"
        "C ${creds}/db.crt 0600 root root - ${pki}/spire-server.chain.pem"
        "C ${creds}/db.key 0600 root root - ${pki}/spire-server.key"
        "C ${creds}/node.crt 0600 root root - ${pki}/machine.chain.pem"
        "C ${creds}/node.key 0600 root root - ${pki}/machine.key"
        "d /var/lib/spire-bootstrap 0755 root root - -"
      ];

      trust.spire.server = {
        enable = true;
        database = {
          host = "machine";
          sslCert = "${creds}/db.crt";
          sslKey = "${creds}/db.key";
          sslRootCert = "${pki}/root.pem";
        };
        upstream = {
          address = "https://machine:8200";
          caCertPath = "${pki}/root.pem";
          clientCertPath = "${creds}/node.crt";
          clientKeyPath = "${creds}/node.key";
        };
      };
      services.spire.server.settings.plugins.NodeAttestor.join_token.plugin_data = { };

      trust.spire.agent = {
        enable = true;
        serverAddress = "machine";
        trustBundlePath = "/var/lib/spire-bootstrap/bundle.pem";
      };
      services.spire.agent.settings = {
        agent.join_token_file = "/var/lib/spire-bootstrap/join_token";
        plugins.NodeAttestor.join_token.plugin_data = { };
      };

      users.users.workload = {
        isNormalUser = true;
      };

      environment.systemPackages = [
        pkgs.jq
        pkgs.openssl
      ];
    };

  testScript =
    { nodes, ... }:
    let
      domain = nodes.machine.trust.domain;
      serverSocket = nodes.machine.services.spire.server.settings.server.socket_path;
      agentSocket = nodes.machine.services.spire.agent.settings.agent.socket_path;
    in
    (import ./lib/pki-spire.nix { inherit pki; })
    + ''
      SERVER = "spire-server"
      SOCK = "-socketPath ${serverSocket}"
      HEALTHY = f"{SERVER} healthcheck {SOCK}"

      machine.wait_for_unit("openbao.service")
      machine.wait_for_open_port(8200)
      machine.wait_for_unit("postgresql.service")

      with subtest("OpenBao: pki-spire under the offline root, certificate auth"):
          setup_pki_spire(machine, "machine", "machine")

      with subtest("the server gets its CA from pki-spire and stores in PostgreSQL"):
          machine.wait_until_succeeds(HEALTHY, timeout=180)
          tables = machine.succeed(
              "su postgres -c \"psql -d spire -Atc 'select count(*) from registered_entries'\""
          )
          assert tables.strip() == "0", tables
          ssl = machine.succeed(
              "su postgres -c \"psql -Atc \\\"select bool_and(ssl) from pg_stat_ssl"
              " join pg_stat_activity using (pid) where usename = 'spire'\\\"\""
          )
          assert ssl.strip() == "t", ssl

      with subtest("an agent joins and a workload gets an SVID"):
          machine.succeed(f"{SERVER} bundle show {SOCK} > /var/lib/spire-bootstrap/bundle.pem")
          token = machine.succeed(f"{SERVER} token generate {SOCK}").split()[1]
          machine.succeed(f"printf %s {token} > /var/lib/spire-bootstrap/join_token")
          machine.succeed(
              f"{SERVER} entry create {SOCK} -selector unix:user:workload"
              f" -parentID spiffe://${domain}/spire/agent/join_token/{token}"
              " -spiffeID spiffe://${domain}/workload"
          )
          machine.succeed("systemctl reset-failed spire-agent; systemctl restart spire-agent")
          machine.wait_until_succeeds(
              "spire-agent healthcheck -socketPath ${agentSocket}", timeout=120
          )
          machine.succeed("install -d -o workload /tmp/svid")
          machine.wait_until_succeeds(
              "su workload -c 'spire-agent api fetch x509"
              " -socketPath ${agentSocket} -write /tmp/svid'",
              timeout=120,
          )

      with subtest("the SVID chains to pki-spire, where the trust bundle ends"):
          san = machine.succeed("openssl x509 -in /tmp/svid/svid.0.pem -noout -ext subjectAltName")
          assert "URI:spiffe://${domain}/workload" in san, san
          # the site's own intermediate and not the offline root (design 13.2)
          bundle = "/var/lib/spire-bootstrap/bundle.pem"
          anchors = machine.succeed(f"openssl x509 -in {bundle} -noout -subject")
          assert "test pki-spire" in anchors, anchors
          assert machine.succeed(f"grep -c 'BEGIN CERTIFICATE' {bundle}").strip() == "1"
          machine.succeed(
              f"openssl verify -partial_chain -CAfile {bundle}"
              " -untrusted /tmp/svid/svid.0.pem /tmp/svid/svid.0.pem"
          )
          chain = machine.succeed(
              "openssl crl2pkcs7 -nocrl -certfile /tmp/svid/svid.0.pem"
              " | openssl pkcs7 -print_certs -noout"
          )
          assert "test pki-spire" in chain, chain

      with subtest("a restart reuses the stored CA without logging in to OpenBao"):
          machine.succeed(
              "cp ${pki}/intruder.chain.pem ${creds}/node.crt"
              " && cp ${pki}/intruder.key ${creds}/node.key"
          )
          machine.succeed("systemctl restart spire-server")
          machine.wait_until_succeeds(HEALTHY, timeout=120)

      with subtest("a certificate the role does not accept yields no CA"):
          # Without its CA key the server has to ask OpenBao for a new one.
          keys = machine.succeed("find /var/lib/private -name keys.json").split()
          assert len(keys) == 1, keys
          since = machine.succeed("date +'%Y-%m-%d %H:%M:%S'").strip()
          machine.succeed(f"systemctl stop spire-server && rm {keys[0]}")
          machine.succeed("systemctl start --no-block spire-server")
          machine.wait_until_succeeds(
              f"journalctl -u spire-server --since '{since}'"
              " | grep -q 'no chain matching all constraints'",
              timeout=120,
          )
          machine.fail(HEALTHY)

      with subtest("the accepted certificate brings the server back"):
          machine.succeed(
              "cp ${pki}/machine.chain.pem ${creds}/node.crt"
              " && cp ${pki}/machine.key ${creds}/node.key"
          )
          machine.wait_until_succeeds(HEALTHY, timeout=180)
    '';
}
