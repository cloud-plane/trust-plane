# SPDX-License-Identifier: Apache-2.0
#
# The SPIRE reconciler (design 14) on one node: it follows a site repository
# over SSH, writes the declared node and workload entries, and a workload gets
# its SVID through the node entry. Refused heads, repair of a manual change,
# the deletion limit, a foreign entry and an unreachable repository.
#
# The server keeps its data in SQLite and signs with its own CA, and `x509pop`
# attests the agent: the datastore, the upstream authority and the production
# node attestor are not what is tested here.
{ self, pkgs, ... }:
let
  pki = import ./lib/pki.nix {
    inherit pkgs;
    nodes = [ "machine" ];
  };
  snakeoil = import ./lib/snakeoil-ssh.nix { inherit pkgs; };
in
pkgs.testers.runNixOSTest {
  name = "trust-spire-reconcile";

  nodes.machine =
    { config, ... }:
    {
      imports = [ self.nixosModules.default ];

      services.spire.server = {
        enable = true;
        settings = {
          server = {
            trust_domain = config.trust.domain;
            bind_address = "127.0.0.1";
            bind_port = 8081;
          };
          plugins = {
            DataStore.sql.plugin_data = {
              database_type = "sqlite3";
              connection_string = "$STATE_DIRECTORY/datastore.sqlite3";
            };
            KeyManager.disk.plugin_data.keys_path = "$STATE_DIRECTORY/keys.json";
            NodeAttestor.x509pop.plugin_data.ca_bundle_path = "${pki}/root.pem";
          };
        };
      };

      trust.spire.agent = {
        enable = true;
        serverAddress = "localhost";
        trustBundlePath = "/var/lib/spire-bootstrap/bundle.pem";
      };
      services.spire.agent.settings.plugins.NodeAttestor.x509pop.plugin_data = {
        private_key_path = "${pki}/machine.key";
        certificate_path = "/var/lib/spire-bootstrap/agent.chain.pem";
      };

      trust.spire.reconciler = {
        enable = true;
        url = "ssh://git@localhost/home/git/site.git";
        sshKeyFile = "/var/lib/spire-reconcile/key";
        knownHostsFile = "/var/lib/spire-reconcile/known_hosts";
        signers.sshKeys = [ snakeoil.snakeOilEd25519PublicKey ];
        intervalSeconds = 5;
        timeoutSeconds = 90;
        deleteLimit = 1;
      };

      services.openssh.enable = true;
      users.users.git = {
        isNormalUser = true;
        openssh.authorizedKeys.keys = [ snakeoil.snakeOilEd25519PublicKey ];
      };
      users.users.workload.isNormalUser = true;
      systemd.tmpfiles.rules = [
        "d /var/lib/spire-bootstrap 0755 root root - -"
        # a file of the host, so that a test can have it arrive late
        "C /var/lib/spire-bootstrap/agent.chain.pem 0644 root root - ${pki}/machine.chain.pem"
      ];
      environment.systemPackages = [ pkgs.git ];
    };

  testScript =
    { nodes, ... }:
    let
      domain = nodes.machine.trust.domain;
      serverSocket = nodes.machine.services.spire.server.settings.server.socket_path;
      agentSocket = nodes.machine.services.spire.agent.settings.agent.socket_path;
    in
    ''
      import json

      DOMAIN = "${domain}"
      SERVER = "spire-server"
      SOCK = "-socketPath ${serverSocket}"
      FETCH = (
          "su workload -c 'spire-agent api fetch x509 -socketPath ${agentSocket}"
          " -write /tmp/svid'"
      )
      RUN = "systemctl start trust-spire-reconciler"
      SIGN = "-c gpg.format=ssh -c user.signingkey=/root/signer -c commit.gpgsign=true"

      def ident(path):
          return f"spiffe://{DOMAIN}{path}"

      def declare(*workloads, sign=SIGN):
          entries = [{
              "name": "node-machine",
              "spiffe_id": ident("/node/machine"),
              "parent_id": ident("/spire/server"),
              "selectors": ["x509pop:subject:cn:machine"],
          }]
          for name in workloads:
              entries.append({
                  "name": name,
                  "spiffe_id": ident(f"/{name}"),
                  "parent_id": ident("/node/machine"),
                  "selectors": [f"unix:user:{name}"],
              })
          text = json.dumps({"trust_domain": DOMAIN, "entries": entries})
          machine.succeed(f"cat > /root/site/spire/{DOMAIN}.json <<'END'\n{text}\nEND")
          machine.succeed(
              "git -C /root/site add spire",
              f"git -C /root/site {sign} commit -q --allow-empty -m declare",
              "git -C /root/site push -q --force /home/git/site.git HEAD:main",
          )

      def held():
          shown = machine.succeed(f"{SERVER} entry show {SOCK} -output json")
          return sorted(e["id"] for e in json.loads(shown)["entries"])

      def refused(why):
          since = machine.succeed("date +'%Y-%m-%d %H:%M:%S'").strip()
          machine.fail(RUN)
          machine.succeed(
              f"journalctl -p err -u trust-spire-reconciler --since '{since}'"
              f" | grep -F '{why}'"
          )

      machine.wait_for_unit("sshd.service")
      machine.wait_until_succeeds(f"{SERVER} healthcheck {SOCK}", timeout=120)

      with subtest("site: repository, signer and read key"):
          machine.succeed(
              "install -m 0600 ${snakeoil.snakeOilEd25519PrivateKey} /root/signer",
              "install -D -m 0600 ${snakeoil.snakeOilEd25519PrivateKey} /var/lib/spire-reconcile/key",
              "ssh-keyscan -t ed25519 localhost > /var/lib/spire-reconcile/known_hosts",
              "git config --global user.name ci && git config --global user.email ci@forge",
              "git config --global safe.directory '*'",
              "git init -q --bare -b main /home/git/site.git && chown -R git: /home/git/site.git",
              "git init -q -b main /root/site && mkdir /root/site/spire",
          )

      with subtest("declared entries are written and a workload gets its SVID"):
          declare("workload")
          machine.succeed(RUN)
          assert held() == ["git.node-machine", "git.workload"], held()
          machine.succeed(f"{SERVER} bundle show {SOCK} > /var/lib/spire-bootstrap/bundle.pem")
          machine.succeed("systemctl reset-failed spire-agent; systemctl restart spire-agent")
          machine.succeed("install -d -o workload /tmp/svid")
          machine.wait_until_succeeds(FETCH, timeout=120)
          san = machine.succeed(
              "${pkgs.openssl}/bin/openssl x509 -in /tmp/svid/svid.0.pem -noout -ext subjectAltName"
          )
          assert ident("/workload") in san, san

      # a missing attestor certificate ends the agent at once, unlike a server
      # that is down, which it waits for by itself
      with subtest("an agent whose certificate arrives late comes up on its own"):
          cert = "/var/lib/spire-bootstrap/agent.chain.pem"
          machine.succeed(f"mv {cert} {cert}.later; systemctl restart --no-block spire-agent")
          machine.sleep(30)
          machine.succeed(f"mv {cert}.later {cert}")
          machine.wait_until_succeeds(
              "spire-agent healthcheck -socketPath ${agentSocket}", timeout=60
          )
          machine.wait_until_succeeds(FETCH, timeout=120)

      with subtest("the timer puts a manual change and a manual deletion back"):
          machine.succeed(
              f"{SERVER} entry update {SOCK} -entryID git.workload -selector unix:uid:0"
              f" -parentID {ident('/node/machine')} -spiffeID {ident('/workload')}"
          )
          machine.wait_until_succeeds(
              f"{SERVER} entry show {SOCK} -entryID git.workload | grep -F unix:user:workload",
              timeout=60,
          )
          machine.succeed(f"{SERVER} entry delete {SOCK} -entryID git.workload")
          machine.wait_until_succeeds(
              f"{SERVER} entry show {SOCK} -entryID git.workload", timeout=60
          )

      with subtest("an unsigned or rewritten head is refused"):
          # from here on only the runs the test starts
          machine.succeed("systemctl stop trust-spire-reconciler.timer")
          declare("intruder", sign="")
          refused("no signature of a listed key")
          assert held() == ["git.node-machine", "git.workload"], held()
          machine.succeed("git -C /root/site reset -q --hard HEAD~1")
          machine.succeed("git -C /root/site checkout -q --orphan rewritten")
          declare("intruder")
          refused("history does not contain")
          assert held() == ["git.node-machine", "git.workload"], held()
          machine.succeed("git -C /root/site checkout -q -f main")

      with subtest("a refused file leaves the accepted one in force"):
          path = f"/root/site/spire/{DOMAIN}.json"
          machine.succeed(f"sed -i 's/\"trust_domain\"/\"admin\": true, \"trust_domain\"/' {path}")
          machine.succeed(
              f"git -C /root/site {SIGN} commit -q -a -m bad",
              "git -C /root/site push -q --force /home/git/site.git HEAD:main",
          )
          refused("is refused")
          assert held() == ["git.node-machine", "git.workload"], held()

      with subtest("a refused write fails the unit"):
          # SPIRE holds one entry of the same IDs and selectors, so it refuses
          machine.succeed(
              f"{SERVER} entry create {SOCK} -entryID copy -selector unix:user:copy"
              f" -parentID {ident('/node/machine')} -spiffeID {ident('/copy')}"
          )
          declare("workload", "copy")
          refused("similar entry")
          assert held() == ["copy", "git.node-machine", "git.workload"], held()
          declare("workload")
          machine.succeed("trust-spire apply --prune copy")

      with subtest("a removed workload gets no SVID"):
          declare()
          machine.succeed(RUN)
          assert held() == ["git.node-machine"], held()
          machine.wait_until_fails(FETCH, timeout=120)

      with subtest("more deletions than the limit wait for an operator"):
          declare("a", "b")
          machine.succeed(RUN)
          declare()
          refused("limit is 1")
          assert held() == ["git.a", "git.b", "git.node-machine"], held()
          machine.succeed("trust-spire apply --max-deletions 2")
          assert held() == ["git.node-machine"], held()

      with subtest("a foreign entry is reported and kept"):
          machine.succeed(
              f"{SERVER} entry create {SOCK} -entryID manual -selector unix:uid:0"
              f" -parentID {ident('/node/machine')} -spiffeID {ident('/manual')}"
          )
          machine.succeed(RUN)
          machine.succeed(
              "journalctl -p err -u trust-spire-reconciler | grep -F 'manual is not declared'"
          )
          assert "manual" in held()
          machine.fail("trust-spire verify")
          machine.succeed("trust-spire apply --prune manual")
          assert held() == ["git.node-machine"], held()
          machine.succeed("trust-spire verify")

      with subtest("without the git server a manual deletion is still repaired"):
          machine.succeed("systemctl stop sshd.service")
          machine.succeed(f"{SERVER} entry delete {SOCK} -entryID git.node-machine")
          machine.succeed(RUN)
          assert held() == ["git.node-machine"], held()

      with subtest("a git server that says nothing does not hang a run"):
          machine.succeed(
              "systemd-run --unit=mute ${pkgs.socat}/bin/socat"
              " TCP-LISTEN:22,fork,reuseaddr EXEC:'${pkgs.coreutils}/bin/sleep infinity'"
          )
          machine.wait_for_open_port(22)
          machine.succeed(f"{SERVER} entry delete {SOCK} -entryID git.node-machine")
          machine.succeed(f"timeout 80 {RUN}")
          assert held() == ["git.node-machine"], held()

      with subtest("a SPIRE server that does not answer fails the run"):
          machine.succeed("systemctl kill -s STOP spire-server")
          # ends by itself, well before this gives up on it
          status, _ = machine.execute(f"timeout 150 {RUN}")
          assert status == 1, status
          machine.succeed("systemctl kill -s CONT spire-server")
          machine.wait_until_succeeds(RUN, timeout=60)
    '';
}
