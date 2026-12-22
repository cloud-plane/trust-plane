# SPDX-License-Identifier: Apache-2.0
#
# Spike: share objects in the PIV retired certificate objects (5FC10D up), so
# that the Tier 0 share cards need not be YubiKeys (design 4.1, 12.7). A VM with
# Nitrokey's PIV and OpenPGP applets on one virtual card, as on the real key:
#
# - PIV leaves the factory with a 3DES management key, which the tool refuses;
#   it is replaced by AES-256;
# - `trust-ops-card` as it is cannot find the card: it selects PIV by the five
#   byte prefix of the application id, the applet wants the nine bytes of
#   SP 800-73. This subtest fails once the tool is fixed;
# - seven share objects, each in its own certificate object: writing needs the
#   management key, reading nothing;
# - read back from PIV, each decrypts on the OpenPGP applet of the same card.
#
# What it cannot show: a real key, a YubiKey, or that a person touched the card.
{ pkgs, ... }:
pkgs.testers.runNixOSTest {
  name = "piv-vpcd";

  nodes.machine = import ../lib/virtual-card.nix { inherit pkgs; };

  testScript = ''
    # the serial of the virtual card, c0ffee01, as PIV GET SERIAL gives it
    serial = 0xC0FFEE01
    # the key piv.py sets
    key = "5a" * 32

    machine.wait_for_unit("virtual-card.service")
    machine.succeed("mkdir -m 700 /root/.gnupg && echo disable-ccid > /root/.gnupg/scdaemon.conf")

    def release_card():
        """Stop scdaemon, which holds the reader, and wait until it is free."""
        machine.succeed("gpgconf --kill all")
        machine.wait_until_fails("pgrep -x scdaemon")

    with subtest("a holder key generated on the card, touch on to decrypt"):
        machine.wait_until_succeeds("gpg --card-status", timeout=60)
        machine.succeed("python3 -I ${../openpgp-vpcd/provision.py}")
        fpr = machine.succeed(
            "gpg --with-colons --list-keys | awk -F: '/^fpr/{print $10; exit}'"
        ).strip()
        machine.succeed(f"gpg --armor --export {fpr} > /root/holder.asc")

    with subtest("the factory 3DES management key is replaced by AES-256"):
        release_card()
        machine.succeed("python3 -I ${./piv.py} set-key")

    with subtest("trust-ops-card cannot select this PIV applet yet"):
        out = machine.fail(f"piv-probe {serial} {key} 2>&1")
        assert f'NoSuchCard("{serial}")' in out, out

    with subtest("the share objects ca init writes, seven CAs' worth"):
        machine.succeed(f"bash ${../openpgp-vpcd/ceremony.sh} /root/holder.asc {fpr} /root/t0")
        written = machine.succeed("ls /root/t0/cards/T0-1/objects/*").split()
        assert len(written) == 5, written
        # prod transport and admin: copies of the stage objects, as a dev build
        # refuses prod
        objects = written + [written[2], written[4]]

    with subtest("one certificate object each: anyone reads, the key writes"):
        release_card()
        machine.log(machine.succeed("python3 -I ${./piv.py} limits"))
        machine.log(machine.succeed(f"python3 -I ${./piv.py} write {' '.join(objects)}"))
        machine.succeed("mkdir /root/back")
        machine.succeed("python3 -I ${./piv.py} read /root/back 7")
        for i, path in enumerate(objects):
            machine.succeed(f"cmp {path} /root/back/{i}")

    with subtest("every share decrypts on the OpenPGP applet of the same card"):
        for i in range(len(objects)):
            machine.succeed(
                f"tail -n +2 /root/back/{i} | gpg --batch --pinentry-mode loopback"
                f" --passphrase 123456 --decrypt > /root/back/{i}.plain"
            )
            machine.succeed(f"head -c4 /root/back/{i}.plain | grep -qx TPS1")
  '';
}
