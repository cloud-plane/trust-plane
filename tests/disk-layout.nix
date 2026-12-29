# SPDX-License-Identifier: Apache-2.0
#
# Installing a node (design 4.3) with the commands of
# docs/development/consuming.md: an operator sends the recovery passphrase over
# SSH and runs `nixos-anywhere` against a machine that runs an installer.
#  - the node mounts by the partition labels that `trust.diskLayout` writes
#  - the system is installed, its boot files signed with keys made on the node
#  - the documented recovery commands open and mount the disk again
# The sandbox has no flake inputs, so `--store-paths` stands in for `--flake`.
{ self, pkgs, ... }:
let
  passphrase = "test-recovery-passphrase-0123456789";
  sshKeys = import ./lib/snakeoil-ssh.nix { inherit pkgs; };

  node = pkgs.nixos {
    imports = [
      self.nixosModules.default
      self.nixosModules.disk-layout
      self.inputs.lanzaboote.nixosModules.lanzaboote
      ../modules/measured-boot.nix
    ];
    trust.diskEncryption.enable = true;
    trust.diskLayout = {
      enable = true;
      disk = "/dev/vdb";
    };
    boot.initrd.availableKernelModules = [
      "virtio_blk"
      "virtio_pci"
    ];
    documentation.enable = false;
    system.stateVersion = "26.11";
  };
  inherit (node) config;
  inherit (config.system.build) toplevel diskoScript;

  mounts = {
    root = config.fileSystems."/".device;
    boot = config.fileSystems."/boot".device;
    luks = config.boot.initrd.luks.devices.cryptroot.device;
  };
in
assert
  mounts == {
    root = "/dev/mapper/cryptroot";
    boot = "/dev/disk/by-partlabel/ESP";
    luks = "/dev/disk/by-partlabel/trust-root";
  };
pkgs.testers.runNixOSTest {
  name = "trust-disk-layout";

  nodes = {
    operator = {
      environment.systemPackages = [ pkgs.nixos-anywhere ];
      virtualisation.additionalPaths = [
        toplevel
        diskoScript
      ];
      virtualisation.memorySize = 2048;
    };

    # What the NixOS installer offers: root over SSH and the install tools.
    installer = {
      services.openssh.enable = true;
      users.users.root.openssh.authorizedKeys.keys = [ sshKeys.snakeOilEd25519PublicKey ];
      environment.systemPackages = [
        pkgs.cryptsetup
        pkgs.nixos-install-tools
      ];
      boot.supportedFilesystems = [ "vfat" ];
      virtualisation = {
        emptyDiskImages = [ 8192 ];
        memorySize = 4096;
        useEFIBoot = true;
      };
    };
  };

  testScript = ''
    start_all()
    operator.wait_for_unit("multi-user.target")
    installer.wait_for_unit("sshd.service")
    operator.succeed("install -m 0600 -D ${sshKeys.snakeOilEd25519PrivateKey} /root/.ssh/id_ed25519")

    with subtest("the passphrase goes over a connection that checks the host key"):
        key = installer.succeed("cat /etc/ssh/ssh_host_ed25519_key.pub").split()
        operator.succeed(f"echo 'installer {key[0]} {key[1]}' > /root/.ssh/known_hosts")
        operator.succeed(
            "echo -n ${passphrase} | ssh -o StrictHostKeyChecking=yes root@installer "
            "'umask 077; cat > /run/recovery'"
        )

    with subtest("nixos-anywhere writes the layout and installs"):
        operator.succeed(
            "nixos-anywhere --phases disko,install "
            "--store-paths ${diskoScript} ${toplevel} "
            "--no-substitute-on-destination root@installer >&2"
        )

    with subtest("partitions"):
        types = installer.succeed("lsblk -no PARTLABEL,PARTTYPE /dev/vdb")
        assert "ESP        c12a7328-f81f-11d2-ba4b-00a0c93ec93b" in types, types
        assert "trust-root ca7d7ccb-63ed-4c53-861c-1742536059cc" in types, types
        installer.succeed("cryptsetup isLuks --type luks2 /dev/disk/by-partlabel/trust-root")

    with subtest("installed, signed with keys that stayed on the node"):
        installer.succeed("test -s /mnt/var/lib/sbctl/keys/db/db.key")
        installer.succeed("ESP_PATH=/mnt/boot ${pkgs.sbctl}/bin/sbctl verify /mnt/boot/EFI/Linux/*.efi >&2")
        installer.succeed("test -e /mnt/nix/var/nix/profiles/system")
        operator.fail("test -e /var/lib/sbctl/keys")

    with subtest("key files for the first boot, the node's and the vendor's"):
        installer.succeed("grep -x 'secure-boot-enroll force' /mnt/boot/loader/loader.conf")
        for name in ["PK", "KEK", "db"]:
            installer.succeed(f"test -s /mnt/boot/loader/keys/auto/{name}.auth")
        installer.succeed("grep -a -q 'Microsoft Corporation' /mnt/boot/loader/keys/auto/db.auth")

    with subtest("recovery: the passphrase opens the disk again"):
        installer.succeed(
            "umount -R /var/lib/sbctl /mnt",
            "cryptsetup close cryptroot",
            "cryptsetup open --key-file=/run/recovery /dev/disk/by-partlabel/trust-root cryptroot",
            "mount /dev/mapper/cryptroot /mnt",
            "mount -o umask=077 /dev/disk/by-partlabel/ESP /mnt/boot",
            "nixos-enter --root /mnt -c 'test -e /etc/NIXOS' >&2",
            "umount -R /mnt",
            "cryptsetup close cryptroot",
        )
  '';
}
