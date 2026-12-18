# SPDX-License-Identifier: Apache-2.0
#
# Operator-driven unseal as the primary model (design 11 D, recorded in
# design 10): with trust.tpmUnseal disabled, OpenBao boots sealed and stays
# sealed until operators enter M-of-N shares. Pins the contract:
#  - no TPM path at boot (no openbao-unseal unit, no sealed blob);
#  - threshold behaviour (one share of two does not unseal);
#  - a re-sealed node (service restart) unseals again IN PLACE: the TPM
#    baseline blocks that behind the PCR-14 lock until reboot (design 4.3),
#    the manual model has no lock — recovery is a ceremony, not a reboot.
{ self, pkgs, ... }:
let
  pki = import ./lib/pki.nix {
    inherit pkgs;
    nodes = [ "node1" ];
  };
in
pkgs.testers.runNixOSTest {
  name = "trust-manual-unseal";

  defaults =
    { config, ... }:
    {
      imports = [ self.nixosModules.default ];
      virtualisation.memorySize = 1536;

      # The model under test: no TPM path at all.
      trust.tpmUnseal.enable = false;

      trust.openbaoRoot = {
        enable = true;
        openFirewall = true;
        tls = {
          certFile = "${pki}/${config.networking.hostName}.chain.pem";
          keyFile = "${pki}/${config.networking.hostName}.key";
          caFile = "${pki}/root.pem";
        };
      };

      environment.systemPackages = [
        pkgs.jq
        pkgs.curl
      ];
    };

  nodes = {
    node1 = { };
  };

  testScript = ''
    import json

    # Default local-listener path of the module (openbao-root pins the
    # default; the listener serves plaintext HTTP on the socket).
    SOCK = "/run/openbao/openbao.sock"

    CA = "${pki}/root.pem"

    def env(node):
        return f"export BAO_ADDR=https://{node.name}:8200 BAO_CACERT={CA}; "

    def bao(node, cmd):
        return node.succeed(env(node) + "bao " + cmd)

    def status(node):
        # `bao status` exits 2 while sealed; parse the JSON either way.
        out = node.succeed(env(node) + "bao status -format=json || true")
        return json.loads(out)

    def wait_sealed(node, sealed):
        # `bao status` exits 2 while sealed and the driver runs commands with
        # pipefail, so tolerate its exit code and judge the JSON only.
        node.wait_until_succeeds(
            env(node)
            + f"{{ bao status -format=json || true; }} | jq -e '.sealed == {str(sealed).lower()}'",
            timeout=120,
        )

    start_all()
    node1.wait_for_unit("multi-user.target")
    node1.wait_for_open_port(8200)

    with subtest("boot is sealed and uninitialised, with no TPM path"):
        s = status(node1)
        assert s["initialized"] is False and s["sealed"] is True, s
        # The TPM unseal unit and its sealed blob must not exist at all.
        node1.fail("systemctl status openbao-unseal.service")
        node1.fail("test -e /var/lib/trust/sealed")

    with subtest("init splits the key 3-of-2 among operators"):
        init = json.loads(
            bao(node1, "operator init -key-shares=3 -key-threshold=2 -format=json")
        )
        shares = init["unseal_keys_b64"]
        assert len(shares) == 3, shares

    with subtest("one share of a two-share threshold does not unseal"):
        bao(node1, f"operator unseal {shares[0]}")
        assert status(node1)["sealed"] is True

    with subtest("two shares unseal the node, per-node and human-driven"):
        bao(node1, f"operator unseal {shares[1]}")
        bao(node1, f"operator unseal {shares[2]}")
        wait_sealed(node1, False)

    with subtest("a restarted service re-seals and unseals again in place"):
        # The TPM baseline blocks this behind the PCR-14 lock until reboot
        # (design 4.3); the manual model has no lock. The boot id proves no
        # reboot happened.
        boot_before = node1.succeed("cat /proc/sys/kernel/random/boot_id").strip()
        node1.succeed("systemctl restart openbao.service")
        wait_sealed(node1, True)
        bao(node1, f"operator unseal {shares[1]}")
        bao(node1, f"operator unseal {shares[2]}")
        wait_sealed(node1, False)
        boot_after = node1.succeed("cat /proc/sys/kernel/random/boot_id").strip()
        assert boot_before == boot_after

    with subtest("the local unix listener unseals without any network path"):
        # Exposure-free fallback: an operator on the node (console or
        # bastion) unseals through the socket, no firewall allowance needed.
        node1.succeed("systemctl restart openbao.service")
        node1.wait_until_succeeds(
            "curl -s --unix-socket "
            + SOCK
            + " http://localhost/v1/sys/seal-status | jq -e '.sealed == true'",
            timeout=120,
        )
        for share in (shares[1], shares[2]):
            node1.succeed(
                "curl -s --unix-socket "
                + SOCK
                + " -X PUT http://localhost/v1/sys/unseal -d '{\"key\": \""
                + share
                + "\"}'"
            )
        node1.wait_until_succeeds(
            "curl -s --unix-socket "
            + SOCK
            + " http://localhost/v1/sys/seal-status | jq -e '.sealed == false'",
            timeout=120,
        )
  '';
}
