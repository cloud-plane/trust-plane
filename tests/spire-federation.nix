# SPDX-License-Identifier: Apache-2.0
#
# Two sites, each its own SPIFFE trust domain (design 13; assumptions A28-A30).
# Each VM runs OpenBao, a SPIRE server and an agent.
#  - `pki-spire` is under the shared offline root, with a DNS name constraint
#    and no URI one; only the intermediate is imported, so a site's bundle ends
#    there
#  - the servers federate; workloads of the two sites call each other with
#    mutual TLS through the `spiffe` crate
#  - a site's `pki-spire` cannot issue an identity the other site accepts
#  - a renewed `pki-spire` certificate reaches the peer
#
# The federation settings are written here: no module sets them yet. SQLite
# stands in for the PostgreSQL cluster and a join token for a node attestor.
{ self, pkgs, ... }:
let
  sites = [
    "site-a"
    "site-b"
  ];
  pki = import ./lib/pki.nix {
    inherit pkgs;
    nodes = sites;
  };
  probe = import ./lib/spiffe-probe.nix { inherit pkgs; };
  creds = "/var/lib/spire-test";
  domainOf = site: "${site}.prod.cloud";

  node =
    site: peer:
    { config, lib, ... }:
    {
      imports = [ self.nixosModules.default ];

      virtualisation.memorySize = 1536;
      trust.domain = domainOf site;

      trust.openbaoRoot = {
        enable = true;
        tls = {
          certFile = "${pki}/${site}.chain.pem";
          keyFile = "${pki}/${site}.key";
          caFile = "${pki}/root.pem";
        };
      };

      systemd.tmpfiles.rules = [
        "d ${creds} 0700 root root - -"
        "C ${creds}/node.crt 0600 root root - ${pki}/${site}.chain.pem"
        "C ${creds}/node.key 0600 root root - ${pki}/${site}.key"
        "d /var/lib/spire-bootstrap 0755 root root - -"
      ];

      trust.spire.server = {
        enable = true;
        # Unused with SQLite, but the module loads them.
        database = {
          sslCert = "${pki}/root.pem";
          sslKey = "${pki}/root.pem";
          sslRootCert = "${pki}/root.pem";
        };
        upstream = {
          address = "https://${site}:8200";
          caCertPath = "${pki}/root.pem";
          clientCertPath = "${creds}/node.crt";
          clientKeyPath = "${creds}/node.key";
        };
      };
      services.spire.server.settings = {
        plugins.DataStore = lib.mkForce {
          sql.plugin_data = {
            database_type = "sqlite3";
            connection_string = "$STATE_DIRECTORY/datastore.sqlite3";
          };
        };
        plugins.NodeAttestor.join_token.plugin_data = { };
        server.federation = {
          bundle_endpoint = {
            address = "0.0.0.0";
            port = 8443;
            refresh_hint = "10s";
          };
          federates_with.${domainOf peer} = {
            bundle_endpoint_url = "https://${peer}:8443";
            bundle_endpoint_profile.https_spiffe.endpoint_spiffe_id = "spiffe://${domainOf peer}/spire/server";
          };
        };
      };

      trust.spire.agent = {
        enable = true;
        serverAddress = site;
        trustBundlePath = "/var/lib/spire-bootstrap/bundle.pem";
      };
      services.spire.agent.settings = {
        agent.join_token_file = "/var/lib/spire-bootstrap/join_token";
        plugins.NodeAttestor.join_token.plugin_data = { };
      };

      networking.firewall.allowedTCPPorts = [
        8443
        9000
      ];
      users.users.workload.isNormalUser = true;
      environment.systemPackages = [
        pkgs.jq
        pkgs.openssl
        probe
      ];
    };
in
pkgs.testers.runNixOSTest {
  name = "trust-spire-federation";

  nodes = {
    site-a = node "site-a" "site-b";
    site-b = node "site-b" "site-a";
  };

  testScript =
    { nodes, ... }:
    let
      serverSocket = nodes.site-a.services.spire.server.settings.server.socket_path;
      agentSocket = nodes.site-a.services.spire.agent.settings.agent.socket_path;
    in
    ''
      import base64
      import json

      SERVER = "spire-server"
      SOCK = "-socketPath ${serverSocket}"
      AGENT = "${agentSocket}"
      DOMAIN = {site_a: "${domainOf "site-a"}", site_b: "${domainOf "site-b"}"}
      NAME = {site_a: "site-a", site_b: "site-b"}
      PEER = {site_a: site_b, site_b: site_a}
      SITES = [site_a, site_b]
      BAO = {}

      def put(node, path, text):
          data = base64.b64encode(text.encode()).decode()
          node.succeed(f"echo {data} | base64 -d > {path}")

      def fingerprints(node, path):
          """The SHA-256 fingerprints of every certificate in a PEM file."""
          out = node.succeed(
              f"openssl crl2pkcs7 -nocrl -certfile {path} | openssl pkcs7 -print_certs"
              " | awk '/BEGIN/{n++} n{print > \"/tmp/cert.\" n}';"
              " for f in /tmp/cert.*; do openssl x509 -in $f -noout -fingerprint -sha256;"
              " done; rm -f /tmp/cert.*"
          )
          return {line.split("=", 1)[1] for line in out.split("\n") if "=" in line}

      def sign_intermediate(node, serial, days):
          """The yearly ceremony: the offline root signs the site's request."""
          node.succeed(
              f"openssl x509 -req -in /root/int.csr -CA ${pki}/root.pem"
              f" -CAkey ${pki}/root.key -set_serial {serial} -sha384 -days {days}"
              " -extfile /root/int.ext -out /root/int.pem"
          )
          # The intermediate alone: the root is not imported (design 13.2).
          BAO[node]("write pki-spire/intermediate/set-signed certificate=@/root/int.pem")

      def setup_openbao(node):
          name = NAME[node]
          env = f"export BAO_ADDR=https://{name}:8200 BAO_CACERT=${pki}/root.pem; "
          init = json.loads(node.succeed(
              env + "bao operator init -key-shares=1 -key-threshold=1 -format=json"
          ))
          node.succeed(env + f"bao operator unseal {init['unseal_keys_b64'][0]}")
          env += f"export BAO_TOKEN={init['root_token']}; "
          BAO[node] = lambda cmd: node.succeed(env + "bao " + cmd)
          bao = BAO[node]
          bao("secrets enable -path=pki-spire pki")
          bao("secrets tune -max-lease-ttl=8760h pki-spire")
          bao("write -field=csr pki-spire/intermediate/generate/internal"
              f" common_name='{name} pki-spire' key_type=ec key_bits=384 > /root/int.csr")
          put(node, "/root/int.ext",
              "basicConstraints=critical,CA:TRUE,pathlen:1\n"
              "keyUsage=critical,keyCertSign,cRLSign\n"
              f"nameConstraints=critical,permitted;DNS:{DOMAIN[node]}\n")
          sign_intermediate(node, 1001 if node == site_a else 2001, 365)
          put(node, "/root/spire.hcl",
              'path "pki-spire/root/sign-intermediate" { capabilities = ["update"] }\n')
          bao("policy write spire-server /root/spire.hcl")
          bao("auth enable cert")
          bao("write auth/cert/certs/spire-server certificate=@${pki}/transport.pem"
              f" allowed_common_names={name} token_policies=spire-server")

      def bundle(node, out):
          node.succeed(f"{SERVER} bundle show {SOCK} > {out}")

      def fetch(node):
          node.succeed("rm -rf /tmp/svid && install -d -o workload /tmp/svid")
          node.wait_until_succeeds(
              f"su workload -c 'spire-agent api fetch x509 -socketPath {AGENT}"
              " -write /tmp/svid' && test -s /tmp/svid/federated_bundle.0.0.pem",
              timeout=120,
          )

      def call(node, to, expected):
          return (
              f"su workload -c 'SPIFFE_ENDPOINT_SOCKET=unix://{AGENT}"
              f" timeout 30 spiffe-probe call {to}:9000 {expected}'"
          )

      def s_client(cert, key, chain):
          return (
              "echo ping | timeout 30 openssl s_client -connect site-a:9000"
              f" -cert {cert} -key {key} -cert_chain {chain} -quiet 2>/dev/null"
              " | grep -q '^hello '"
          )

      start_all()
      for node in SITES:
          node.wait_for_unit("openbao.service")
          node.wait_for_open_port(8200)

      with subtest("each site's pki-spire is signed by the offline root"):
          for node in SITES:
              setup_openbao(node)

      with subtest("A28: a site's bundle is its own intermediate, not the root"):
          for node in SITES:
              node.wait_until_succeeds(f"{SERVER} healthcheck {SOCK}", timeout=180)
              bundle(node, "/root/bundle.pem")
              got = fingerprints(node, "/root/bundle.pem")
              want = fingerprints(node, "/root/int.pem")
              assert len(want) == 1 and got == want, \
                  (got, want, fingerprints(node, "${pki}/root.pem"))

      with subtest("first bundles are checked against the offline root and set by hand"):
          for node in SITES:
              peer = PEER[node]
              bundle(node, "/root/bundle.pem")
              node.succeed("openssl verify -CAfile ${pki}/root.pem /root/bundle.pem")
              spiffe = node.succeed(f"{SERVER} bundle show {SOCK} -format spiffe")
              put(peer, "/root/peer.json", spiffe)
              peer.succeed(
                  f"{SERVER} bundle set {SOCK} -format spiffe -path /root/peer.json"
                  f" -id spiffe://{DOMAIN[node]}"
              )

      with subtest("workloads get an SVID and the peer's bundle"):
          for node in SITES:
              domain = DOMAIN[node]
              bundle(node, "/var/lib/spire-bootstrap/bundle.pem")
              token = node.succeed(f"{SERVER} token generate {SOCK}").split()[1]
              node.succeed(f"printf %s {token} > /var/lib/spire-bootstrap/join_token")
              node.succeed(
                  f"{SERVER} entry create {SOCK} -selector unix:user:workload"
                  f" -parentID spiffe://{domain}/spire/agent/join_token/{token}"
                  f" -spiffeID spiffe://{domain}/workload"
                  f" -federatesWith spiffe://{DOMAIN[PEER[node]]}"
              )
              node.succeed("systemctl reset-failed spire-agent; systemctl restart spire-agent")
              node.wait_until_succeeds(
                  f"spire-agent healthcheck -socketPath {AGENT}", timeout=120
              )
          for node in SITES:
              fetch(node)
              assert fingerprints(node, "/tmp/svid/federated_bundle.0.0.pem") == \
                  fingerprints(PEER[node], "/root/int.pem")

      with subtest("A30: the spiffe crate verifies across sites, both ways"):
          for node in SITES:
              node.succeed(
                  "systemd-run --unit=probe --uid=workload"
                  f" --setenv=SPIFFE_ENDPOINT_SOCKET=unix://{AGENT}"
                  f" spiffe-probe serve 0.0.0.0:9000 spiffe://{DOMAIN[PEER[node]]}/workload"
              )
              node.wait_for_open_port(9000)
          for node in SITES:
              peer = PEER[node]
              out = node.succeed(call(node, NAME[peer], f"spiffe://{DOMAIN[peer]}/workload"))
              assert f"spiffe://{DOMAIN[node]}/workload" in out, out
          # The name, not just the chain, is what is authorised.
          site_b.fail(call(site_b, "site-a", "spiffe://${domainOf "site-a"}/other"))

      with subtest("site B's pki-spire cannot issue an identity of site A"):
          # The leaf profile of an SVID, so that only the issuer is in question.
          BAO[site_b]("write pki-spire/roles/forge allow_any_name=true require_cn=false"
                      " 'allowed_uri_sans=*' key_type=ec key_bits=256 ttl=1h"
                      " basic_constraints_valid_for_non_ca=true key_usage=DigitalSignature")

          def issue(prefix, spiffe_id):
              got = json.loads(BAO[site_b](
                  f"write -format=json pki-spire/issue/forge uri_sans={spiffe_id}"
              ))["data"]
              put(site_b, f"/root/{prefix}.pem", got["certificate"] + "\n")
              put(site_b, f"/root/{prefix}.key", got["private_key"] + "\n")
              put(site_b, f"/root/{prefix}.chain", got["issuing_ca"] + "\n")
              return s_client(f"/root/{prefix}.pem", f"/root/{prefix}.key",
                              f"/root/{prefix}.chain")

          # Control: a certificate B issues under its own name is accepted by
          # site A, whose server admits site B's workload.
          site_b.succeed(issue("own", "spiffe://${domainOf "site-b"}/workload"))
          # Now serve site A's own workload only, and present that name from B.
          site_a.succeed(
              "systemctl stop probe && systemd-run --unit=probe-local --uid=workload"
              f" --setenv=SPIFFE_ENDPOINT_SOCKET=unix://{AGENT}"
              " spiffe-probe serve 0.0.0.0:9000 spiffe://${domainOf "site-a"}/workload"
          )
          site_a.wait_for_open_port(9000)
          site_a.succeed(s_client("/tmp/svid/svid.0.pem", "/tmp/svid/svid.0.key",
                                  "/tmp/svid/svid.0.pem"))
          site_b.fail(issue("forged", "spiffe://${domainOf "site-a"}/workload"))
          site_a.wait_until_succeeds(
              "journalctl -u probe-local | grep -q 'rejected .*UnknownIssuer'", timeout=30
          )

      with subtest("A29: a renewed pki-spire certificate reaches the peer"):
          old = fingerprints(site_a, "/root/int.pem")
          sign_intermediate(site_a, 1002, 366)
          new = fingerprints(site_a, "/root/int.pem")
          assert new != old
          issuers = json.loads(BAO[site_a]("list -format=json pki-spire/issuers"))
          default = json.loads(BAO[site_a]("read -format=json pki-spire/config/issuers"))
          print(f"issuers: {issuers}; default: {default['data']}")
          # A second certificate for the key is a second issuer, and the default
          # stays on the first until it is switched.
          old_default = default["data"]["default"]
          pem = BAO[site_a](f"read -field=certificate pki-spire/issuer/{old_default}")
          put(site_a, "/tmp/issuer.pem", pem + "\n")
          assert fingerprints(site_a, "/tmp/issuer.pem") == old
          for issuer in issuers:
              pem = BAO[site_a](f"read -field=certificate pki-spire/issuer/{issuer}")
              put(site_a, "/tmp/issuer.pem", pem + "\n")
              if fingerprints(site_a, "/tmp/issuer.pem") == new:
                  BAO[site_a](f"write pki-spire/config/issuers default={issuer}")
          site_a.succeed(f"{SERVER} localauthority x509 prepare {SOCK}")
          site_a.succeed(f"{SERVER} bundle show {SOCK} > /root/bundle.pem")
          assert fingerprints(site_a, "/root/bundle.pem") == old | new
          site_b.wait_until_succeeds(
              f"{SERVER} bundle list {SOCK} -id spiffe://${domainOf "site-a"}"
              " > /root/peer.pem && [ $(grep -c BEGIN /root/peer.pem) = 2 ]",
              timeout=120,
          )
          assert fingerprints(site_b, "/root/peer.pem") == old | new
          # And it reaches the workloads, which verify with it.
          for node, path in [(site_a, "bundle.0.pem"), (site_b, "federated_bundle.0.0.pem")]:
              for attempt in range(60):
                  fetch(node)
                  if fingerprints(node, f"/tmp/svid/{path}") == old | new:
                      break
                  node.sleep(2)
              assert fingerprints(node, f"/tmp/svid/{path}") == old | new
          site_a.succeed(
              "systemctl stop probe-local && systemd-run --unit=probe-renewed"
              f" --uid=workload --setenv=SPIFFE_ENDPOINT_SOCKET=unix://{AGENT}"
              " spiffe-probe serve 0.0.0.0:9000 spiffe://${domainOf "site-b"}/workload"
          )
          site_a.wait_for_open_port(9000)
          site_a.succeed(f"{SERVER} localauthority x509 activate {SOCK}"
                         " -authorityID $(" f"{SERVER} localauthority x509 show {SOCK}"
                         " -output json | jq -r .prepared.authority_id)")
          site_b.wait_until_succeeds(
              call(site_b, "site-a", "spiffe://${domainOf "site-a"}/workload"), timeout=60
          )
    '';
}
