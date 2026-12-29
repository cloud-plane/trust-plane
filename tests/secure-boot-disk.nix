# SPDX-License-Identifier: Apache-2.0
#
# The encrypted root on the host's boot chain (design 4.3), and the rotation of
# its Secure Boot keys. `/dev/vdb` is the node's disk.
#  - `systemd-boot` enrols the node's keys into firmware in setup mode
#  - the TPM slot, enrolled under Secure Boot, opens the disk unattended
#  - `trust-secureboot rotate` leaves a node that boots with the new keys; the
#    TPM refuses until the disk is enrolled again
#  - firmware reset to setup mode afterwards takes the new keys, not the old
{ self, pkgs, ... }:
let
  passphrase = "test-recovery-passphrase-0123456789";
in
pkgs.testers.runNixOSTest {
  name = "trust-secure-boot-disk";
  globalTimeout = 1800;

  nodes.machine =
    { pkgs, ... }:
    {
      imports = [
        self.nixosModules.default
        ./lib/restartable-tpm.nix
      ];

      virtualisation = {
        emptyDiskImages = [ 768 ];
        memorySize = 2048;
        useBootLoader = true;
        useEFIBoot = true;
        mountHostNixStore = true;
        tpm.enable = true;
      };
      boot.loader.systemd-boot.enable = true;
      boot.initrd.availableKernelModules = [ "tpm_tis" ];
      environment.systemPackages = [
        pkgs.cryptsetup
        pkgs.sbctl
      ];

      specialisation.encrypted.configuration =
        { config, lib, ... }:
        {
          imports = [
            self.inputs.lanzaboote.nixosModules.lanzaboote
            ../modules/measured-boot.nix
          ];
          trust.diskEncryption = {
            enable = true;
            device = "/dev/vdb";
          };
          # qemu-vm replaces the LUKS devices; hand it the module's own.
          boot.initrd.luks.devices = lib.mkVMOverride {
            cryptroot = config.trust.diskEncryption.luksDevice;
          };
          virtualisation.rootDevice = "/dev/mapper/cryptroot";
          environment.systemPackages = [ pkgs.openssl ];
        };
    };

  testScript =
    { nodes, ... }:
    let
      encrypted = nodes.machine.specialisation.encrypted.configuration.system.build.toplevel;
    in
    ''
      DB = "/sys/firmware/efi/efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f"
      STUBS = "/boot/EFI/Linux/*.efi /boot/EFI/systemd/systemd-bootx64.efi /boot/EFI/BOOT/BOOTX64.EFI"

      def db_cert():
          return machine.succeed(
              "openssl x509 -in /var/lib/sbctl/keys/db/db.pem -outform der | od -An -v -tx1 | tr -d ' \n'"
          ).strip()

      def firmware_trusts(cert):
          return cert in machine.succeed(f"od -An -v -tx1 {DB} | tr -d ' \n'")

      def pcr7():
          return machine.succeed("cat /sys/class/tpm/tpm0/pcr-sha256/7").strip()

      def secure_boot():
          out = machine.succeed("bootctl status")
          assert "Secure Boot: enabled (user)" in out, out
          assert "/dev/mapper/cryptroot" in machine.succeed("findmnt -no SOURCE /")

      def start():
          machine.start(allow_reboot=True)
          machine.connected = False

      def passphrase_boot():
          start()
          machine.wait_for_console_text("Please enter passphrase")
          machine.send_console("${passphrase}\n")
          machine.wait_for_unit("multi-user.target")
          secure_boot()

      def unattended_boot():
          machine.succeed("sync")
          machine.crash()
          start()
          machine.wait_for_unit("multi-user.target", timeout=300)
          secure_boot()

      def enroll():
          machine.succeed("echo ${passphrase} | trust-disk enroll")

      start()
      machine.wait_for_unit("multi-user.target")

      with subtest("rotation is refused while the firmware does not enforce the keys"):
          out = machine.fail("${encrypted}/sw/bin/trust-secureboot rotate 2>&1")
          assert "Secure Boot is not enforced" in out, out

      with subtest("install: signed boot files, key files, an encrypted root"):
          machine.succeed("sbctl create-keys")
          machine.succeed("nix-env -p /nix/var/nix/profiles/system --set ${encrypted}")
          machine.succeed("${encrypted}/sw/bin/trust-secureboot resign >&2")
          machine.succeed("test -s /boot/loader/keys/auto/db.auth")
          machine.succeed("echo -n ${passphrase} | cryptsetup luksFormat -q --iter-time=1 /dev/vdb -")
          machine.succeed("echo -n ${passphrase} | cryptsetup open -q /dev/vdb cryptroot")
          machine.succeed("mkfs.ext4 -q /dev/mapper/cryptroot")
          machine.succeed("mkdir -p /mnt && mount /dev/mapper/cryptroot /mnt && mkdir -p /mnt/var/lib /mnt/nix/var/nix")
          machine.succeed("cp -a /var/lib/sbctl /mnt/var/lib/")
          machine.succeed("cp -a /nix/var/nix/profiles /mnt/nix/var/nix/")
          machine.succeed("umount /mnt && cryptsetup close cryptroot && sync")
          machine.crash()

      with subtest("first boot: the firmware takes the keys, the disk asks"):
          passphrase_boot()
          first = db_cert()
          assert firmware_trusts(first)

      with subtest("after enrolment the node boots unattended"):
          enroll()
          unattended_boot()
          enrolled_pcr7 = pcr7()

      with subtest("rotation is refused for a key the firmware does not hold"):
          machine.succeed("cp -a /var/lib/sbctl /root/sbctl && rm -r /var/lib/sbctl/keys && sbctl create-keys")
          out = machine.fail("trust-secureboot rotate 2>&1")
          assert "firmware does not hold" in out, out
          out = machine.succeed("trust-secureboot resign 2>&1")
          assert "firmware does not hold" in out, out
          machine.succeed("rm -r /var/lib/sbctl && cp -a /root/sbctl /var/lib/sbctl")
          machine.succeed("trust-secureboot resign >&2")

      with subtest("a failed key change leaves the previous keys to restore"):
          machine.succeed("mount -o remount,ro /sys/firmware/efi/efivars")
          out = machine.fail("trust-secureboot rotate 2>&1")
          assert "Do not run 'trust-secureboot resign'" in out, out
          machine.succeed("mount -o remount,rw /sys/firmware/efi/efivars")
          assert db_cert() != first, "the failure came before sbctl replaced the keys"
          backup = out.split("The previous keys are in ")[1].split()[0].rstrip(".")
          # Private keys, and what an operator copies back: root's alone, and
          # not where another user could have made the directory first.
          assert backup.startswith("/var/lib/sbctl/backup/"), backup
          assert machine.succeed("stat -c '%U %a' /var/lib/sbctl/backup").strip() == "root 700"
          machine.succeed(f"cp -a {backup}/. /var/lib/sbctl/keys/")
          assert db_cert() == first and firmware_trusts(first)

      with subtest("rotate: new keys in the firmware, on the boot files and on the ESP"):
          machine.succeed("trust-secureboot rotate >&2")
          second = db_cert()
          assert second != first
          assert firmware_trusts(second) and not firmware_trusts(first)
          machine.succeed(f"for f in {STUBS}; do sbctl verify $f | grep -q 'is signed' || exit 1; done")
          machine.succeed("sync")
          machine.crash()

      with subtest("after rotation the TPM refuses until the disk is enrolled again"):
          passphrase_boot()
          assert pcr7() != enrolled_pcr7
          enroll()
          unattended_boot()

      with subtest("a rotation that stops after the key change is finished by resign"):
          # A file where the key directory goes: writing the key files fails.
          machine.succeed("rm -r /boot/loader/keys && touch /boot/loader/keys")
          out = machine.fail("trust-secureboot rotate 2>&1")
          assert "do not reboot, run 'trust-secureboot resign'" in out, out
          third = db_cert()
          assert third != second and firmware_trusts(third)
          machine.succeed("rm /boot/loader/keys && trust-secureboot resign >&2")
          machine.succeed(f"for f in {STUBS}; do sbctl verify $f | grep -q 'is signed' || exit 1; done")
          machine.succeed("test -s /boot/loader/keys/auto/db.auth && sync")

      with subtest("firmware reset to setup mode takes the new keys"):
          machine.shutdown()
          (machine.state_dir / "machine-efi-vars.fd").unlink()
          passphrase_boot()
          assert firmware_trusts(third) and not firmware_trusts(second)
    '';
}
