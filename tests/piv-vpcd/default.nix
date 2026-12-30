# SPDX-License-Identifier: Apache-2.0
#
# Tier 0 share cards that are not YubiKeys (design 4.1, 12.7): the shipped
# hardware path of `trust-ops-tier0`, with `pcscd`, `gpg` and `scdaemon`, against
# Nitrokey's PIV and OpenPGP applets on one virtual card behind `vpcd`.
#
# - a holder key generated on the card, with touch on for decryption;
# - `ca init` of the root and the dev transport CA stages both shares on the
#   card, the management key typed at the prompt;
# - `ca sign` reads the root share back and decrypts it on the card, the PIN
#   typed at the prompt; a wrong PIN signs nothing, and the card is then below
#   the manifest's minimum of PIN tries until the right PIN is used;
# - two decryptions on the card back to back, without reinserting it (the
#   crate's hardware test, which otherwise needs a real card);
# - a `ca sign` killed while it works on the card leaves no daemon holding it;
# - `openssl` verifies the transport CA certificate against the root.
#
# The binary is the dev build, for `--degraded` and a threshold of 1; the cards
# are on the real code path. What the test cannot
# show: that a person touched the card (the virtual card answers itself), how a
# real Nitrokey behaves (its PIV keys live in a secure element), and how a
# YubiKey behaves. `pkgs/virtual-card` tests the card layer alone.
{ pkgs, ... }:
let
  # the crate's test binary, for the tests that want a card
  cardTests =
    (pkgs.callPackage ../../pkgs/trust-ops {
      crate = "trust-ops-tier0";
      dev = true;
    }).overrideAttrs
      {
        postInstall = ''
          for t in $(find target -type f -executable -path '*/deps/trust_ops_tier0-*'); do
            # `grep -c`, not `-q`: the test binary fails if its reader exits early.
            if [ "$("$t" --list --ignored | grep -c decrypts_on_the_card)" -gt 0 ]; then
              install -D "$t" $out/libexec/card-tests
            fi
          done
          test -x $out/libexec/card-tests
        '';
      };
in
pkgs.testers.runNixOSTest {
  name = "piv-vpcd";

  nodes.machine = {
    imports = [ (import ../lib/virtual-card.nix { inherit pkgs; }) ];
    environment.systemPackages = [ pkgs.openssl ];
  };

  testScript = ''
    import json

    key = "5a" * 32
    work = "/root/t0"
    ceremony = f"{work}/ceremony"

    machine.wait_for_unit("virtual-card.service")
    machine.succeed("mkdir -m 700 /root/.gnupg && echo disable-ccid > /root/.gnupg/scdaemon.conf")

    def release_card():
        """Stop scdaemon, which holds the reader, and wait until it is free."""
        machine.succeed("gpgconf --kill all")
        machine.wait_until_fails("pgrep -x scdaemon")

    with subtest("a holder key generated on the card, touch on to decrypt"):
        machine.wait_until_succeeds("gpg --card-status", timeout=60)
        status = machine.succeed("gpg --card-status --with-colons")
        # not a YubiKey: the applet's serial is the PIV one in hex
        assert "vendor:000f:Nitrokey:" in status, status
        assert "serial:C0FFEE01:" in status, status
        machine.succeed("python3 -I ${../../lab/ceremony/provision.py}")
        fpr = machine.succeed(
            "gpg --with-colons --list-keys | awk -F: '/^fpr/{print $10; exit}'"
        ).strip()
        machine.succeed(f"gpg --armor --export {fpr} > /root/holder.asc")

    with subtest("two decryptions back to back, the card left in the reader"):
        release_card()
        machine.succeed(
            "TRUST_OPS_HW_GPG=${pkgs.gnupg}/bin/gpg TRUST_OPS_HW_PUBKEY=/root/holder.asc"
            f" TRUST_OPS_HW_FPR={fpr} TRUST_OPS_HW_SERIAL=3237998081"
            " TRUST_OPS_HW_READER='Virtual PCD 00 00' TRUST_OPS_HW_PIN=123456"
            " ${cardTests}/libexec/card-tests --ignored --exact --test-threads=1"
            " gpg::tests::a_share_wrapped_to_the_holder_decrypts_on_the_card"
            " | grep '1 passed'"
        )
        machine.fail("pgrep -x scdaemon")

    with subtest("the factory 3DES management key is replaced by AES-256"):
        release_card()
        machine.succeed(f"python3 -I ${../../lab/ceremony/set-key.py} {key}")

    machine.succeed(f"bash ${./ceremony.sh} /root/holder.asc {fpr} {work}")
    pin = machine.succeed(f"sha256sum {ceremony}/tier0.json").split()[0]

    def tier0(command, secrets):
        return (
            f"TRUST_OPS_SIMULATED_ROOT_OK=1 {secrets} python3 -I ${./answer.py}"
            f" trust-ops-tier0 ca {command} --env dev --ceremony-dir {ceremony}"
            f" --manifest-sha256 {pin} --degraded --actor ci 2>&1"
        )

    with subtest("ca init stages the shares on the card"):
        for ca in ["root", "transport --site loc"]:
            out = machine.succeed(tier0(f"init --ca {ca}", f"MGMT_KEY={key}"))
            assert "PIV management key of card 3237998081" in out, out

    csr = f"{ceremony}/ca/dev-loc-transport/ca.csr.pem"
    ticket = {
        "id": "dev-transport-1", "ca": "root", "env": "dev", "profile": "sub-ca",
        "subject_cn": "example dev-loc-transport CA", "ttl_days": 90,
        "for_ca": "dev-loc-transport",
        "csr_sha256": machine.succeed(f"sha256sum {csr}").split()[0],
    }
    machine.succeed(f"echo '{json.dumps(ticket)}' > {work}/ticket.json")
    sign = f"sign --ca root --csr {csr} --ticket {work}/ticket.json"
    installed = f"{ceremony}/ca/dev-loc-transport/ca.crt.pem"

    with subtest("a wrong PIN signs nothing"):
        out = machine.fail(tier0(sign, "PIN=000000"))
        assert "OpenPGP PIN of card 3237998081" in out, out
        machine.fail(f"test -e {installed}")

    with subtest("a card short of a PIN try is refused before the PIN"):
        out = machine.fail(tier0(sign, "PIN=123456"))
        assert "2 PIN tries left" in out, out
        assert "OpenPGP PIN of card" not in out, out

    with subtest("the right PIN, used once, restores the tries"):
        release_card()
        machine.succeed(
            f"echo x | gpg --batch --trust-model always -r {fpr} --encrypt"
            " | gpg --batch --pinentry-mode loopback --passphrase 123456 --decrypt"
        )
        release_card()

    with subtest("ca sign decrypts the root share on the card"):
        out = machine.succeed(tier0(sign, "PIN=123456"))
        assert "OpenPGP PIN of card 3237998081" in out, out
        machine.succeed(f"openssl verify -CAfile {ceremony}/ca/root/ca.crt.pem {installed}")

    with subtest("a killed run leaves no daemon holding the card"):
        release_card()
        ticket["id"] = "dev-transport-2"
        machine.succeed(f"echo '{json.dumps(ticket)}' > {work}/ticket.json")
        machine.succeed(f"rm {installed}")
        machine.succeed(f"({tier0(sign, 'PIN=123456')}) >/root/killed.log 2>&1 &")
        # stopped at work on the card, then killed: it cleans nothing up itself
        machine.succeed(
            "timeout 60 sh -c 'until pgrep -x scdaemon >/dev/null; do :; done'"
            " && pkill -STOP -x trust-ops-tier0 && pgrep -x scdaemon"
        )
        machine.succeed("pkill -KILL -x trust-ops-tier0")
        machine.wait_until_fails("pgrep -x scdaemon", timeout=30)
        machine.fail(f"test -e {installed}")
        # the killed run had already taken its ticket, and a ticket signs once
        ticket["id"] = "dev-transport-3"
        machine.succeed(f"echo '{json.dumps(ticket)}' > {work}/ticket.json")
        machine.succeed(tier0(sign, "PIN=123456"))
  '';
}
