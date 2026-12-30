# SPDX-License-Identifier: Apache-2.0
#
# Day-2 unseal with the operators' cards (design 10, 12.7): a real OpenBao is
# initialised to the keys of virtual cards, each share is decrypted on its card
# by the lab's tool (lab/card) and piped to `trust-ops unseal submit`, as
# `lab/trust-lab unseal` does, and again after OpenBao has restarted.
#
# What it cannot show: a real device, or the NixOS module's unit and listeners.
{ pkgs, ... }:
let
  python = pkgs.python3.withPackages (p: [
    p.pyscard
    p.cryptography
  ]);
  virtualCard = pkgs.callPackage ../pkgs/virtual-card { };
  trust-ops = pkgs.callPackage ../pkgs/trust-ops { };
  pki = import ./lib/pki.nix {
    inherit pkgs;
    nodes = [ "node1" ];
  };
  # the scripts find each other by their place in the repository
  sources = pkgs.runCommand "card-unseal-sources" { } ''
    mkdir -p $out/tests
    cp -r ${../lab} $out/lab
    cp -r ${./virtual-cards} $out/tests/virtual-cards
  '';
  baoConfig = pkgs.writeText "bao.hcl" ''
    storage "raft" {
      path    = "/var/lib/bao-test"
      node_id = "node1"
    }
    listener "tcp" {
      address       = "127.0.0.1:8200"
      tls_cert_file = "${pki}/node1.chain.pem"
      tls_key_file  = "${pki}/node1.key"
    }
    api_addr     = "https://node1:8200"
    cluster_addr = "https://node1:8201"
  '';
in
pkgs.testers.runNixOSTest {
  name = "card-unseal";

  nodes.machine = {
    imports = [ ../pkgs/virtual-card/pcscd.nix ];
    virtualisation.memorySize = 2048;
    networking.hosts."127.0.0.1" = [ "node1" ];
    environment.systemPackages = [
      pkgs.gnupg
      pkgs.jq
      pkgs.openbao
      pkgs.openssl
      pkgs.python3
      trust-ops
    ];
    environment.variables = {
      TRUST_LAB_DIR = "/root/lab";
      VIRTUAL_CARD = "${virtualCard}/bin/virtual-card";
      LAB_CARD_PYTHON = "${python}/bin/python3";
      TRUST_OPS_SITE_DIR = "/root/site";
      TRUST_OPS_NODE = "node1";
    };
    systemd.services.bao-test = {
      serviceConfig = {
        ExecStart = "${pkgs.openbao}/bin/bao server -config=${baoConfig}";
        StateDirectory = "bao-test";
      };
    };
  };

  testScript = ''
    card = "python3 -I ${sources}/lab/card"
    public = "/root/lab/state/public"
    operators = ["alice", "bob", "carol"]

    # `grep -c`, not `-q`: trust-ops fails if its reader exits early.
    def seal_status(expected):
        machine.wait_until_succeeds(
            f"trust-ops node seal-status 2>/dev/null | grep -c '{expected}'", timeout=300
        )

    def submit(name):
        return machine.succeed(
            f"{card} decrypt {name} /root/artifacts/{name}.pgp"
            f" | trust-ops unseal submit --actor {name} 2>&1",
            timeout=600,
        )

    machine.wait_for_unit("pcscd.service")
    machine.succeed("systemctl start bao-test.service")

    with subtest("a card per operator, and a roster of their public keys"):
        machine.succeed(f"{card} new {' '.join(operators)} 2>&1", timeout=900)
        records = " ".join(f"{public}/{name}.json" for name in operators)
        machine.succeed(
            "mkdir -p /root/site && jq -s --rawfile ca ${pki}/root.pem '{"
            ' root_of_trust: "test", site: "test", env: "dev", threshold: 2,'
            ' operators: map(. + {role: "custodian"}),'
            ' nodes: [{name: "node1", ip: "127.0.0.1", api_url: "https://node1:8200"}],'
            " api_ca_pem: $ca}' "
            f"{records} > /root/site/roster.json"
        )
        seal_status("initialized=false sealed=true")

    with subtest("init wraps each share to its operator's card"):
        machine.succeed(
            "trust-ops ceremony init --no-custodians --actor alice"
            " --out-dir /root/artifacts 2>&1",
            timeout=600,
        )
        seal_status("initialized=true sealed=true")

    with subtest("two cards unseal, one does not"):
        assert "still sealed" in submit("alice")
        seal_status("sealed=true")
        submit("bob")
        seal_status("sealed=false")

    with subtest("after a restart, another pair of cards unseals again"):
        machine.succeed("systemctl restart bao-test.service")
        seal_status("initialized=true sealed=true")
        submit("carol")
        seal_status("sealed=true")
        submit("alice")
        seal_status("sealed=false")

    with subtest("no card is left in the reader"):
        machine.succeed(f"{card} status | grep -x 'reader empty'")
        machine.fail("pgrep -f bin/virtual-card")
  '';
}
