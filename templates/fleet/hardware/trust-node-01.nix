# SPDX-License-Identifier: Apache-2.0
#
# Replace with this machine's `nixos-generate-config --no-filesystems` output.
{ lib, ... }:
{
  # Partitions and mounts: the layout the installer writes. Name the whole disk
  # by a stable path; everything on it is destroyed.
  trust.diskLayout = {
    enable = true;
    disk = "/dev/disk/by-id/REPLACE-ME";
  };
  nixpkgs.hostPlatform = lib.mkDefault "x86_64-linux";
}
