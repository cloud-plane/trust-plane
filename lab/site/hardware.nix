# SPDX-License-Identifier: Apache-2.0
#
# The virtual hardware of the lab nodes, in place of nixos-generate-config.
{
  boot.initrd.availableKernelModules = [
    "virtio_blk"
    "virtio_pci"
  ];
  # The passphrase prompt goes to the serial console, where trust-lab answers it.
  boot.kernelParams = [
    "console=tty0"
    "console=ttyS0,115200"
  ];
  fileSystems."/" = {
    device = "/dev/mapper/cryptroot";
    fsType = "ext4";
  };
  fileSystems."/boot" = {
    device = "/dev/disk/by-label/ESP";
    fsType = "vfat";
    options = [ "umask=077" ];
  };
  nixpkgs.hostPlatform = "x86_64-linux";
}
