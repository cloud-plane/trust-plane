# SPDX-License-Identifier: Apache-2.0
#
# Spike: can the Tier 0 share cards use the OpenPGP card applet only, so that
# any vendor's card works (design 4.1, 12.7)? A VM with Nitrokey's applet
# (`opcard`) as a virtual card behind `vpcd`, driven by the real `pcscd`, `gpg`
# and `scdaemon`:
#
# - a holder key generated on the card, with touch on for decryption;
# - `trust-ops-card` reads the touch mode and PIN tries from the applet;
# - the share objects of seven CAs, a full holder's load, fit together in the
#   private use data object 0102, which anyone reads and only the admin PIN
#   writes. Five come from `ca init`; a dev build refuses prod, so the two prod
#   ones are stood in for by the stage ones (whose labels are longer);
# - each of them decrypts on the card with the user PIN.
#
# What it cannot show: that a person touched the card (the virtual card answers
# itself), and how a YubiKey behaves.
{ pkgs, ... }:
let
  virtualCard = pkgs.callPackage ../../pkgs/virtual-openpgp-card { };
  tier0 = pkgs.callPackage ../../pkgs/trust-ops {
    crate = "trust-ops-tier0";
    dev = true;
  };
  python = pkgs.python3.withPackages (p: [ p.pyscard ]);
in
pkgs.testers.runNixOSTest {
  name = "openpgp-vpcd";

  nodes.machine =
    { config, lib, ... }:
    {
      services.pcscd = {
        enable = true;
        # vpcd is not hotpluggable and installs outside `pcsc/drivers`, so it
        # is named by its reader configuration instead of `plugins`
        readerConfigs = [ (builtins.readFile "${pkgs.vsmartcard-vpcd}/etc/reader.conf.d/vpcd") ];
      };
      # without `-x`: the virtual card's connection does not count as a client,
      # so an idle pcscd would exit under it
      systemd.services.pcscd = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = lib.mkForce [
          ""
          "${lib.getExe config.services.pcscd.package} -f -c /etc/reader.conf"
        ];
      };

      systemd.services.virtual-openpgp-card = {
        wantedBy = [ "multi-user.target" ];
        after = [ "pcscd.service" ];
        requires = [ "pcscd.service" ];
        serviceConfig = {
          ExecStart = "${virtualCard}/bin/virtual-openpgp-card c0ffee01";
          Restart = "on-failure";
          RestartSec = 1;
        };
      };

      environment.systemPackages = [
        pkgs.gnupg
        pkgs.jq
        python
        tier0
        virtualCard
      ];
    };

  testScript = ''
    machine.wait_for_unit("virtual-openpgp-card.service")
    machine.succeed("mkdir -m 700 /root/.gnupg && echo disable-ccid > /root/.gnupg/scdaemon.conf")

    def release_card():
        """Stop scdaemon, which holds the reader, and wait until it is free."""
        machine.succeed("gpgconf --kill all")
        machine.wait_until_fails("pgrep -x scdaemon")

    with subtest("gpg sees the card, as a Nitrokey"):
        machine.wait_until_succeeds("gpg --card-status", timeout=60)
        status = machine.succeed("gpg --card-status --with-colons")
        assert "vendor:000f:Nitrokey:" in status, status
        # the four serial bytes in hex, not the decimal of PIV GET SERIAL
        assert "serial:C0FFEE01:" in status, status

    with subtest("a holder key generated on the card, touch on to decrypt"):
        machine.succeed("python3 -I ${./provision.py}")
        status = machine.succeed("gpg --card-status --with-colons")
        assert "uif:0:1:0:" in status, status
        fpr = machine.succeed(
            "gpg --with-colons --list-keys | awk -F: '/^fpr/{print $10; exit}'"
        ).strip()
        machine.succeed(f"gpg --armor --export {fpr} > /root/holder.asc")

    with subtest("trust-ops-card reads the policy objects of this applet"):
        release_card()
        out = machine.succeed("openpgp-probe").strip()
        assert out == "touch=1 pin_retries=3", out

    with subtest("the share objects ca init writes, seven CAs' worth"):
        machine.succeed(f"bash ${./ceremony.sh} /root/holder.asc {fpr} /root/t0")
        written = machine.succeed("ls /root/t0/cards/T0-1/objects/*").split()
        # root, dev transport and admin, stage transport and admin
        assert [p[-6:] for p in written] == [
            "5f0100", "5f0111", "5f0112", "5f0121", "5f0122"
        ], written
        # prod transport and admin: copies of the stage objects
        objects = written + [written[2], written[4]]
        machine.log(machine.succeed("wc -c /root/t0/cards/T0-1/objects/*"))

    with subtest("0102 holds them: anyone reads, the admin PIN writes"):
        release_card()
        machine.log(machine.succeed("python3 -I ${./store.py} limits"))
        machine.log(machine.succeed(f"python3 -I ${./store.py} write {' '.join(objects)}"))
        machine.succeed("mkdir /root/back")
        machine.succeed("python3 -I ${./store.py} read /root/back")
        for i, path in enumerate(objects):
            machine.succeed(f"cmp {path} /root/back/{i}")

    decrypt = (
        "tail -n +2 /root/back/{i} | gpg --batch --pinentry-mode loopback"
        " --passphrase {pin} --decrypt"
    )

    with subtest("every share decrypts on the card"):
        for i in range(len(objects)):
            machine.succeed(decrypt.format(i=i, pin="123456") + f" > /root/back/{i}.plain")
            machine.succeed(f"head -c4 /root/back/{i}.plain | grep -qx TPS1")

    with subtest("a wrong PIN fails and costs a try"):
        release_card()
        machine.fail(decrypt.format(i=0, pin="000000"))
        release_card()
        out = machine.succeed("openpgp-probe").strip()
        assert out == "touch=1 pin_retries=2", out

    with subtest("the same seven shares wrapped to RSA-4096 holders"):
        # sizes only, with a software key: would they still fit?
        machine.succeed(
            "mkdir -m 700 /root/rsa && export GNUPGHOME=/root/rsa && "
            "gpg --batch --pinentry-mode loopback --passphrase ''' "
            "--quick-generate-key rsa@example.test rsa4096 encr never"
        )
        total = 0
        for i in range(len(objects)):
            tag = int(machine.succeed(f"head -n1 /root/back/{i} | wc -c"))
            wrapped = int(machine.succeed(
                "GNUPGHOME=/root/rsa gpg --batch --trust-model always "
                f"-r rsa@example.test --encrypt < /root/back/{i}.plain | wc -c"
            ))
            total += 2 + tag + wrapped
        machine.log(f"RSA-4096: seven objects would take {total} of 4096 bytes")
  '';
}
