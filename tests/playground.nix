# SPDX-License-Identifier: Apache-2.0
#
# Interactive playground: the bao-cluster VMs (3 TPM-backed OpenBao nodes plus
# an admin workstation, throw-away PKI) with an empty scenario. Not a check;
# exposed as `packages.x86_64-linux.playground`. Run:
#
#   nix build -L .#playground && ./result/bin/nixos-test-driver
#
# then, in the REPL:
#
#   exec(driver.tests)   # defines the helpers in the REPL; boots nothing
#   start_all()
#   bootstrap()          # init once, deliver unseal key via TPMs, wait unsealed
#   node1.shell_interact()
#
# `test_script()` would NOT work here: the driver runs the script in a private
# namespace, so `bootstrap` and friends never reach the REPL.
#
# Test-only SSH from the host, loopback only (root, empty password):
#
#   ssh -p 2201 root@127.0.0.1   # node1 (2202 node2, 2203 node3, 2204 admin)
{
  self,
  lib,
  pkgs,
}:
(import ./bao-cluster.nix { inherit self lib pkgs; }).extend {
  modules = [
    (
      { nodes, ... }:
      let
        # Host loopback port -> guest sshd, one per VM.
        sshPorts = {
          node1 = 2201;
          node2 = 2202;
          node3 = 2203;
          admin = 2204;
        };
      in
      {
        name = lib.mkForce "trust-playground";

        # Throw-away VMs only: root with an empty password (the test driver
        # already sets it), reachable solely via a loopback-bound forward.
        defaults =
          { config, ... }:
          {
            services.openssh = {
              enable = true;
              settings = {
                PermitRootLogin = "yes";
                PermitEmptyPasswords = "yes";
              };
            };
            security.pam.services.sshd.allowNullPassword = true;
            virtualisation.forwardPorts = [
              {
                from = "host";
                host.address = "127.0.0.1";
                host.port = sshPorts.${config.networking.hostName};
                guest.port = 22;
              }
            ];
          };

        testScript = lib.mkForce ''
          import json

          nodes = [node1, node2, node3]
          CA = "${nodes.node1.trust.openbaoRoot.tls.caFile}"

          def env(node, token=None):
              e = f"export BAO_ADDR=https://{node.name}:8200 BAO_CACERT={CA}; "
              if token:
                  e += f"export BAO_TOKEN={token}; "
              return e

          def bao(node, cmd, token=None):
              return node.succeed(env(node, token) + "bao " + cmd)

          def status(node):
              return json.loads(node.succeed(env(node) + "bao status -format=json || true"))

          def b64(node, path):
              return node.succeed(f"base64 -w0 {path}").strip()

          def put_b64(node, path, data):
              node.succeed(f"echo {data} | base64 -d > {path}")

          def deliver_unseal_key(node, key):
              node.succeed("trust-tpm-enroll /root/enroll")
              put_b64(admin, "/root/ek.pub", b64(node, "/root/enroll/ek.pub"))
              name = node.succeed("cat /root/enroll/ak.name.hex").strip()
              admin.succeed(
                  f"printf %s '{key}' | trust-tpm-makecredential --ek /root/ek.pub --name {name} --out /root/cred.blob"
              )
              put_b64(node, "/root/cred.blob", b64(admin, "/root/cred.blob"))
              node.succeed("trust-tpm-receive --cred /root/cred.blob")

          def bootstrap():
              """Day-0: init node1, TPM-deliver the key to all nodes, wait for unseal."""
              for n in nodes:
                  n.wait_for_unit("openbao.service")
                  n.wait_for_open_port(8200)
              init = json.loads(bao(node1, "operator init -key-shares=1 -key-threshold=1 -format=json"))
              for n in nodes:
                  deliver_unseal_key(n, init["unseal_keys_b64"][0])
              for n in nodes:
                  n.wait_until_succeeds(env(n) + "bao status -format=json | jq -e '.sealed == false'", timeout=600)
              print("root token:", init["root_token"])
              print("unseal key:", init["unseal_keys_b64"][0])
              return init
        '';
      }
    )
  ];
}
