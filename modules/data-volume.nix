# SPDX-License-Identifier: Apache-2.0
#
# LUKS2 data volume for everything secret a node keeps (design 4.3): unlocked
# by the TPM (`pcrs`), with a recovery passphrase for escrow. Covered by the
# `data-volume` VM test.
#
# Nothing formats a disk by itself: an operator runs `trust-data-volume init`
# once, then reboots. Until then the node boots, but every unit listed in
# `directories` stays down, so nothing secret reaches the unencrypted disk.
#
# The volume is unlocked after the initrd, by /etc/crypttab. It protects a
# stolen disk only: once unlocked, the volume key is in kernel memory.
{
  config,
  lib,
  pkgs,
  utils,
  ...
}:
let
  cfg = config.trust.dataVolume;
  name = "trustdata";
  mapper = "/dev/mapper/${name}";
  pcrs = lib.concatMapStringsSep "+" toString cfg.pcrs;
  unitOf = path: "${utils.escapeSystemdPath path}.mount";

  tool = pkgs.writeShellApplication {
    name = "trust-data-volume";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.cryptsetup
      pkgs.e2fsprogs
      pkgs.findutils
      pkgs.util-linux
      config.systemd.package
    ];
    text = ''
      device=${lib.escapeShellArg cfg.device}

      die() {
        echo "trust-data-volume: $*" >&2
        exit 1
      }

      [ "''${1:-}" = init ] || die "usage: trust-data-volume init"
      [ -b "$device" ] || die "$device is not a block device"
      # blkid exits 2 when it finds no filesystem, partition table or header.
      rc=0
      blkid -p "$device" > /dev/null || rc=$?
      [ "$rc" = 2 ] || die "$device is not blank; refusing to format it (wipefs removes old signatures)"
      for dir in ${lib.escapeShellArgs (lib.attrNames cfg.directories)}; do
        if [ -d "$dir" ] && [ -n "$(find "$dir" -type f -print -quit)" ]; then
          die "$dir holds files that the volume would hide; move them away first"
        fi
      done

      umask 077
      work=$(mktemp -d -p /run trust-data.XXXXXX)
      cleanup() {
        umount "$work/mnt" 2> /dev/null || true
        [ -e ${mapper} ] && cryptsetup close ${name}
        rm -rf "$work"
      }
      trap cleanup EXIT

      if [ -t 0 ]; then
        read -rsp "Recovery passphrase (for escrow): " pass
        echo
        read -rsp "Again: " again
        echo
        [ "$pass" = "$again" ] || die "the passphrases differ"
      else
        read -r pass
      fi
      [ "''${#pass}" -ge 20 ] || die "the recovery passphrase needs at least 20 characters"
      printf %s "$pass" > "$work/key"

      cryptsetup luksFormat --type luks2 --batch-mode --key-file="$work/key" "$device"
      systemd-cryptenroll --unlock-key-file="$work/key" \
        --tpm2-device=auto --tpm2-pcrs=${pcrs} "$device"
      cryptsetup open --key-file="$work/key" "$device" ${name}
      mkfs.ext4 -q -L ${name} ${mapper}
      mkdir "$work/mnt"
      mount ${mapper} "$work/mnt"
      ${lib.concatStrings (
        lib.mapAttrsToList (path: d: ''
          mkdir -p "$work/mnt"${lib.escapeShellArg (dirOf path)}
          chmod 0755 "$work/mnt"${lib.escapeShellArg (dirOf path)}
          install -d -m ${d.mode} "$work/mnt"${lib.escapeShellArg path}
        '') cfg.directories
      )}
      echo "$device is ready; reboot to unlock it with the TPM"
    '';
  };

  unitNames = lib.unique (lib.concatMap (d: d.units) (lib.attrValues cfg.directories));
  pathsOf = unit: lib.attrNames (lib.filterAttrs (_: d: lib.elem unit d.units) cfg.directories);
in
{
  options.trust.dataVolume = {
    enable = lib.mkEnableOption "the LUKS2 data volume, unlocked by the TPM";

    device = lib.mkOption {
      type = lib.types.str;
      default = "/dev/disk/by-partlabel/trust-data";
      description = "Block device that holds the volume.";
    };

    pcrs = lib.mkOption {
      type = lib.types.listOf lib.types.int;
      default = [ 7 ];
    };

    mountPoint = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/trust-data";
    };

    directories = lib.mkOption {
      default = { };
      description = "State directories that live on the volume, by path.";
      type = lib.types.attrsOf (
        lib.types.submodule {
          options = {
            mode = lib.mkOption {
              type = lib.types.str;
              default = "0700";
              description = "Mode of the directory when it is created.";
            };
            units = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ ];
              description = "Services that must not run without it.";
            };
          };
        }
      );
    };
  };

  config = lib.mkIf cfg.enable {
    security.tpm2.enable = true;
    environment.systemPackages = [ tool ];

    environment.etc.crypttab.text = ''
      ${name} ${cfg.device} - tpm2-device=auto,nofail,x-systemd.device-timeout=30s
    '';

    # Ordered before local-fs.target (so before tmpfiles sets ownership), but
    # only wanted by it: a node without the volume still boots.
    systemd.mounts = [
      {
        what = mapper;
        where = cfg.mountPoint;
        type = "ext4";
        wantedBy = [ "local-fs.target" ];
        requires = [ "systemd-cryptsetup@${name}.service" ];
        after = [ "systemd-cryptsetup@${name}.service" ];
      }
    ]
    ++ lib.mapAttrsToList (path: _: {
      what = "${cfg.mountPoint}${path}";
      where = path;
      type = "none";
      options = "bind";
      wantedBy = [ "local-fs.target" ];
      requires = [ (unitOf cfg.mountPoint) ];
      after = [ (unitOf cfg.mountPoint) ];
    }) cfg.directories;

    # systemd refuses DynamicUser services if this is readable by others.
    systemd.tmpfiles.rules = [ "d /var/lib/private 0700 root root - -" ];

    systemd.services = lib.genAttrs unitNames (unit: {
      unitConfig.RequiresMountsFor = pathsOf unit;
    });
  };
}
