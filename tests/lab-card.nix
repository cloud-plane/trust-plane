# SPDX-License-Identifier: Apache-2.0
#
# The lab's card tool (lab/card) against a real `pcscd` with `vpcd`: cards made
# as one file each, the ceremony scenarios of tests/virtual-cards on the tool's
# hardware path, and a file decrypted on a card (design 4.1, 4.3, 12.7).
#
# What it cannot show: a real device among the holders.
{ pkgs, ... }:
let
  python = pkgs.python3.withPackages (p: [
    p.pyscard
    p.cryptography
  ]);
  virtualCard = pkgs.callPackage ../pkgs/virtual-card { };
  tier0 = pkgs.callPackage ../pkgs/trust-ops {
    crate = "trust-ops-tier0";
    dev = true;
  };
  # the scripts find each other by their place in the repository
  sources = pkgs.runCommand "lab-card-sources" { } ''
    mkdir -p $out/tests
    cp -r ${../lab} $out/lab
    cp -r ${./virtual-cards} $out/tests/virtual-cards
  '';
in
pkgs.testers.runNixOSTest {
  name = "lab-card";

  nodes.machine = {
    imports = [ ../pkgs/virtual-card/pcscd.nix ];
    environment.systemPackages = [
      pkgs.gnupg
      pkgs.jq
      pkgs.openssl
      pkgs.python3
      tier0
    ];
    environment.variables = {
      TRUST_LAB_DIR = "/root/lab";
      VIRTUAL_CARD = "${virtualCard}/bin/virtual-card";
      LAB_CARD_PYTHON = "${python}/bin/python3";
      TRUST_OPS_SIMULATED_ROOT_OK = "1";
    };
  };

  testScript = ''
    card = "python3 -I ${sources}/lab/card"
    state = "/root/lab/state"
    custodians = [f"t0-{i}" for i in range(1, 4)]

    machine.wait_for_unit("pcscd.service")

    with subtest("one file per person"):
        machine.succeed(f"{card} new alice {' '.join(custodians)} 2>&1")
        files = machine.succeed(f"cd {state}/cards && stat -c '%a %n' *").split("\n")
        assert "600 alice.card" in files and "600 t0-3.card" in files, files
        machine.succeed(f"{card} status | grep -x 'reader empty'")
        machine.fail(f"{card} insert bob")

    with subtest("a real device just unplugged is waited for"):
        machine.succeed("python3 -I -B ${sources}/tests/virtual-cards/unplug.py ${sources}/lab/card")

    with subtest("ceremony behaviour, each scenario from one saved ceremony"):
        out = machine.succeed(
            "python3 -I ${sources}/tests/virtual-cards/scenarios.py $(command -v trust-ops-tier0) </dev/null 2>&1",
            timeout=2400,
        )
        print(out)

    with subtest("a person decrypts with their card"):
        machine.succeed(
            f"jq -r .public_key_armor {state}/public/alice.json | gpg --batch --import"
            f" && fpr=$(jq -r .fingerprint {state}/public/alice.json)"
            " && echo the-share | gpg --batch --trust-model always -r $fpr --encrypt > /root/share.pgp"
        )
        machine.succeed("gpgconf --kill all")
        machine.succeed(f"{card} decrypt alice /root/share.pgp | grep -x the-share")
        machine.succeed(f"{card} remove")
        machine.fail("pgrep -f bin/virtual-card")
  '';
}
