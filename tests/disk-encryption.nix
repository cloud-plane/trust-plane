# SPDX-License-Identifier: Apache-2.0
#
# The encrypted root (design 4.3). `/dev/vdb` is the node's disk, `/dev/vdc`
# holds a copy of its LUKS header for the attacks to work on.
#  - the first boot asks for the passphrase; `enroll` makes the next unattended
#  - the running system cannot unseal the key
#  - with another PCR 7 value the TPM refuses, the passphrase still opens
#  - a substituted root volume cannot open the original one
# Secure Boot is off here; `secure-boot` covers PCR 7 under Secure Boot.
{ self, pkgs, ... }:
let
  passphrase = "test-recovery-passphrase-0123456789";
  attacker = "attacker-passphrase-0123456789";
in
pkgs.testers.runNixOSTest {
  name = "trust-disk-encryption";

  nodes.machine =
    { lib, pkgs, ... }:
    {
      imports = [
        self.nixosModules.default
        ./lib/restartable-tpm.nix
      ];

      virtualisation = {
        emptyDiskImages = [
          768
          64
        ];
        memorySize = 2048;
        useBootLoader = true;
        useEFIBoot = true;
        mountHostNixStore = true;
        efi.OVMF = pkgs.OVMFFull;
        tpm.enable = true;
      };
      boot.loader.systemd-boot.enable = true;
      boot.initrd.availableKernelModules = [ "tpm_tis" ];

      environment.systemPackages = [
        pkgs.cryptsetup
        pkgs.tpm2-tools
      ];

      specialisation.encrypted.configuration =
        { config, ... }:
        {
          trust.diskEncryption = {
            enable = true;
            device = "/dev/vdb";
            requireSecureBoot = false;
          };
          # qemu-vm replaces the LUKS devices; hand it the module's own.
          boot.initrd.luks.devices = lib.mkVMOverride {
            cryptroot = config.trust.diskEncryption.luksDevice;
          };
          virtualisation.rootDevice = "/dev/mapper/cryptroot";
          # As `trust.adminAccess` does on a real node.
          security.sudo.extraConfig = "Defaults use_pty, log_input, log_output";
        };
    };

  testScript =
    { nodes, ... }:
    let
      encrypted = nodes.machine.specialisation.encrypted.configuration.system.build.toplevel;
    in
    ''
      ZEROS = "0" * 64
      ATTACH = (
          "timeout 60 ${pkgs.systemd}/lib/systemd/systemd-cryptsetup"
          " attach probe /dev/vdc - tpm2-device=auto,headless=true"
      )

      def pcr15():
          return machine.succeed("cat /sys/class/tpm/tpm0/pcr-sha256/15").strip()

      def type_passphrase(value):
          machine.wait_for_console_text("Please enter passphrase")
          machine.send_console(value + "\n")
          machine.wait_for_unit("multi-user.target")

      def unattended_boot():
          machine.succeed("sync")
          machine.crash()
          machine.start()
          machine.wait_for_unit("multi-user.target", timeout=300)
          assert "/dev/mapper/cryptroot" in machine.succeed("findmnt -no SOURCE /")

      def copy_header():
          machine.succeed("dd if=/dev/vdb of=/dev/vdc bs=1M count=32 oflag=direct")

      machine.wait_for_unit("multi-user.target")

      with subtest("install: an encrypted root next to the running system"):
          machine.succeed("echo -n ${passphrase} | cryptsetup luksFormat -q --iter-time=1 /dev/vdb -")
          machine.succeed("echo -n ${passphrase} | cryptsetup open -q /dev/vdb cryptroot")
          machine.succeed("mkfs.ext4 -q /dev/mapper/cryptroot")
          machine.succeed("cryptsetup close cryptroot")
          machine.succeed("${encrypted}/bin/switch-to-configuration boot")
          machine.succeed("sync")
          machine.crash()

      with subtest("first boot asks for the passphrase and measures the volume key"):
          machine.start()
          type_passphrase("${passphrase}")
          assert "/dev/mapper/cryptroot" in machine.succeed("findmnt -no SOURCE /")
          assert pcr15() != ZEROS, "the volume key was not measured into PCR 15"

      with subtest("enrol refuses when Secure Boot is required and off"):
          machine.succeed("sed 's/^require_sb=0/require_sb=1/' $(readlink -f $(which trust-disk)) > /tmp/strict")
          out = machine.fail("echo ${passphrase} | bash /tmp/strict enroll 2>&1")
          assert "Secure Boot is off" in out, out

      with subtest("after enrolment the node boots unattended"):
          sudo_logged = "find /var/log/sudo-io -type f -exec zcat -f {} + | grep -a "
          machine.succeed("echo control-input-91c4 | sudo cat")
          machine.succeed(sudo_logged + "control-input-91c4")
          machine.succeed("echo ${passphrase} | sudo trust-disk enroll")
          machine.fail(sudo_logged + "${passphrase}")
          unattended_boot()

      with subtest("the raw disk does not show what the node wrote"):
          machine.succeed("echo plaintext-marker-7f3a > /var/lib/marker && sync")
          machine.fail("grep -qa plaintext-marker-7f3a /dev/vdb")

      with subtest("the running system cannot unseal the disk key"):
          copy_header()
          machine.fail(ATTACH)
          # Control: the same command works for a slot without PCR 15.
          machine.succeed(
              "PASSWORD=${passphrase} systemd-cryptenroll --wipe-slot=tpm2"
              " --tpm2-device=auto --tpm2-pcrs=7 /dev/vdc"
          )
          machine.succeed(ATTACH)
          machine.succeed("cryptsetup close probe")

      with subtest("another PCR 7 value: the TPM refuses, the passphrase opens"):
          machine.succeed("tpm2_pcrextend 7:sha256=" + "11" * 32)
          machine.fail(ATTACH)
          machine.succeed("echo -n ${passphrase} | cryptsetup open --key-file=- /dev/vdc probe")
          machine.succeed("cryptsetup close probe")

      with subtest("enrol again replaces the TPM slot"):
          unattended_boot()
          machine.succeed("echo ${passphrase} | trust-disk enroll")
          assert machine.succeed("trust-disk status | grep -c ' tpm2$'").strip() == "1"
          unattended_boot()

      with subtest("a substituted root volume cannot open the original one"):
          copy_header()
          machine.succeed("truncate -s 256M /dev/shm/fake")
          machine.succeed("echo -n ${attacker} | cryptsetup luksFormat -q --iter-time=1 /dev/shm/fake -")
          machine.succeed("echo -n ${attacker} | cryptsetup open -q /dev/shm/fake fake")
          machine.succeed("mkfs.ext4 -q /dev/mapper/fake && cryptsetup close fake")
          machine.succeed("dd if=/dev/shm/fake of=/dev/vdb bs=1M oflag=direct")
          machine.crash()
          machine.start()
          type_passphrase("${attacker}")
          assert pcr15() != ZEROS
          machine.fail(ATTACH)
          # The original header is intact: only the TPM refuses.
          machine.succeed("echo -n ${passphrase} | cryptsetup open --key-file=- /dev/vdc probe")
    '';
}
