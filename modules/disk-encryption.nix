# SPDX-License-Identifier: Apache-2.0
#
# Encrypted root (design 4.3): one LUKS2 volume holds everything a node keeps,
# unlocked by the TPM in the initrd, with a recovery passphrase for escrow.
# Covered by the `disk-encryption` VM test.
#
# Secure Boot verifies the boot image, not the filesystem it mounts. The TPM
# slot therefore also asks for PCR 15 to hold its initial value. The initrd
# extends PCR 15 with the key of the volume it unlocks, so neither a running
# system nor whatever a substituted root volume starts can unseal the key.
#
# The installer creates the volume (docs/development/consuming.md). The first
# boot asks for the passphrase; `trust-disk enroll` then adds the TPM slot.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.trust.diskEncryption;
  name = "cryptroot";
  mapper = "/dev/mapper/${name}";
  pcrs = lib.concatMapStringsSep "+" toString cfg.pcrs;
  zeros = lib.concatStrings (lib.genList (_: "0") 64);

  tool = pkgs.writeShellApplication {
    name = "trust-disk";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.cryptsetup
      config.systemd.package
    ];
    text = ''
      # hardware-configuration.nix may name the device differently.
      device=${lib.escapeShellArg config.boot.initrd.luks.devices.${name}.device}
      require_sb=${if cfg.requireSecureBoot then "1" else "0"}

      die() {
        echo "trust-disk: $*" >&2
        exit 1
      }

      case "''${1:-}" in
        status)
          systemd-cryptenroll "$device"
          cryptsetup luksDump "$device"
          ;;
        enroll)
          if [ "$require_sb" = 1 ]; then
            var=/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c
            [ "$(od -An -t u1 -j 4 -N 1 "$var" 2> /dev/null | tr -d ' ')" = 1 ] ||
              die "Secure Boot is off: the key would be bound to the wrong state"
          fi
          # Without the initrd's measurement the slot would open for any root.
          [ "$(cat /sys/class/tpm/tpm0/pcr-sha256/15)" != ${zeros} ] ||
            die "PCR 15 is empty: the initrd did not measure the volume key"

          umask 077
          key=$(mktemp -p /run trust-disk.XXXXXX)
          trap 'rm -f "$key"' EXIT
          if [ -t 0 ]; then
            read -rsp "Recovery passphrase: " pass
            echo
          else
            read -r pass
          fi
          printf %s "$pass" > "$key"
          systemd-cryptenroll --unlock-key-file="$key" --wipe-slot=tpm2 \
            --tpm2-device=auto --tpm2-pcrs=${pcrs}+15:sha256=${zeros} "$device"
          echo "enrolled; the next boot unlocks $device with the TPM"
          ;;
        *)
          die "usage: trust-disk enroll|status"
          ;;
      esac
    '';
  };
in
{
  options.trust.diskEncryption = {
    enable = lib.mkEnableOption "the LUKS2 root volume, unlocked by the TPM";

    device = lib.mkOption {
      type = lib.types.str;
      default = "/dev/disk/by-partlabel/trust-root";
      description = "Block device that holds the root volume.";
    };

    pcrs = lib.mkOption {
      type = lib.types.listOf lib.types.int;
      default = [ 7 ];
      description = "PCRs the TPM slot is bound to, besides PCR 15.";
    };

    requireSecureBoot = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Refuse to enrol the TPM while Secure Boot is off.";
    };

    luksDevice = lib.mkOption {
      type = lib.types.attrs;
      readOnly = true;
      internal = true;
      default = {
        inherit (cfg) device;
        crypttabExtraOpts = [
          "tpm2-device=auto"
          "tpm2-measure-pcr=yes"
        ];
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = (config.fileSystems."/".device or null) == mapper;
        message = "trust.diskEncryption: fileSystems.\"/\".device must be ${mapper}.";
      }
      {
        assertion = config.boot.initrd.systemd.emergencyAccess == false;
        message = "trust.diskEncryption: a shell in the initrd could unseal the disk key.";
      }
    ];

    security.tpm2.enable = true;
    environment.systemPackages = [ tool ];
    # `trust-disk enroll` reads the recovery passphrase: keep it out of the sudo
    # I/O log.
    security.sudo.extraConfig = "Defaults!/run/current-system/sw/bin/trust-disk !log_input";

    boot.initrd.availableKernelModules = [
      "tpm_crb"
      "tpm_tis"
    ];
    boot.initrd.luks.devices.${name} = {
      device = lib.mkDefault cfg.luksDevice.device;
      inherit (cfg.luksDevice) crypttabExtraOpts;
    };
    # systemd measures the volume key only for a stub that measures the boot,
    # or when told to. The command line is part of the signed image.
    boot.kernelParams = [ "systemd.tpm2_measured_os=1" ];
  };
}
