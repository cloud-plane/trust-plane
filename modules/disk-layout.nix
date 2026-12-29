# SPDX-License-Identifier: Apache-2.0
#
# The disk an installer writes (design 4.3): an ESP and one LUKS2 root, as
# `trust.diskEncryption` unlocks it, described once for `disko`. `nixos-anywhere`
# runs it against the NixOS installer, and the node gets its mounts from it, so
# its hardware configuration names no filesystem. Imported with the `disko`
# module (`nixosModules.disk-layout`). Covered by the `disk-layout` VM test.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.trust.diskLayout;
  lanzaboote = config.boot.lanzaboote or { enable = false; };

  # lanzaboote signs what it installs: the keys must be there first. Made on the
  # node, on the encrypted root, so they never leave it.
  createKeys = lib.optionalString lanzaboote.enable ''
    mkdir -p /mnt${lanzaboote.pkiBundle} ${lanzaboote.pkiBundle}
    mountpoint -q ${lanzaboote.pkiBundle} || mount --bind /mnt${lanzaboote.pkiBundle} ${lanzaboote.pkiBundle}
    test -e ${lanzaboote.pkiBundle}/keys/db/db.key || ${lib.getExe pkgs.sbctl} create-keys
  '';

  # The keys for the firmware, on the ESP, where `systemd-boot` enrols them from
  # if the firmware is in setup mode. Which vendor keys go with them follows
  # lanzaboote's `autoEnrollKeys` options; its service is not used, as it would
  # only write these files one boot later.
  enrolls = lanzaboote.enable && (lanzaboote.settings.secure-boot-enroll or null) != null;
  exportKeys = lib.optionalString enrolls (
    let
      vendor = lanzaboote.autoEnrollKeys;
      args = lib.cli.toCommandLineShellGNU { } {
        export = "auth";
        microsoft = vendor.includeMicrosoftKeys;
        firmware-builtin = vendor.includeFirmwareBuiltinKeys;
        tpm-eventlog = vendor.includeChecksumsFromTPM;
        yes-this-might-brick-my-machine = vendor.allowBrickingMyMachine;
      };
    in
    ''
      (
        cd "$(${pkgs.coreutils}/bin/mktemp -d)"
        ${lib.getExe pkgs.sbctl} enroll-keys ${args}
        ${pkgs.coreutils}/bin/install -D -t /mnt/boot/loader/keys/auto PK.auth KEK.auth db.auth
      )
    ''
  );
in
{
  options.trust.diskLayout = {
    enable = lib.mkEnableOption "the disk layout of a node, written by the installer";

    disk = lib.mkOption {
      type = lib.types.str;
      example = "/dev/disk/by-id/nvme-eui.0000000000000000";
      description = "Whole disk the node is installed on. Everything on it is destroyed.";
    };

    passphraseFile = lib.mkOption {
      type = lib.types.str;
      default = "/run/recovery";
      description = "File on the installer that holds the recovery passphrase.";
    };
  };

  config = lib.mkIf cfg.enable {
    disko.devices.disk.system = {
      type = "disk";
      device = cfg.disk;
      content = {
        type = "gpt";
        partitions = {
          ESP = {
            priority = 1;
            label = "ESP";
            type = "EF00";
            size = "1G";
            content = {
              type = "filesystem";
              format = "vfat";
              extraArgs = [
                "-F"
                "32"
                "-n"
                "ESP"
              ];
              mountpoint = "/boot";
              mountOptions = [ "umask=077" ];
              # After `/`, which holds the keys: disko mounts it first.
              postMountHook = exportKeys;
            };
          };
          root = {
            label = "trust-root";
            type = "8309";
            size = "100%";
            content = {
              type = "luks";
              name = "cryptroot";
              passwordFile = cfg.passphraseFile;
              extraFormatArgs = [
                "--type"
                "luks2"
              ];
              content = {
                type = "filesystem";
                format = "ext4";
                extraArgs = [
                  "-L"
                  "nixos"
                ];
                mountpoint = "/";
                postMountHook = createKeys;
              };
            };
          };
        };
      };
    };
  };
}
