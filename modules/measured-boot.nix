# SPDX-License-Identifier: Apache-2.0
#
# Boot chain of a trust-plane host (design 4.3): a lanzaboote UKI under Secure
# Boot. Shared by the Tier 1 profile and the `secure-boot` VM test, so that the
# test boots the settings the hosts run. Requires the lanzaboote module.
#
# `trust-secureboot` rotates the keys on the node, covered by the
# `secure-boot-disk` VM test.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  exportKeys = import ./lib/export-secure-boot-keys.nix {
    inherit lib pkgs;
    vendor = config.boot.lanzaboote.autoEnrollKeys;
  };
  # As `trust.diskLayout`: no key files for a host that does not enrol from them.
  enrolls = (config.boot.lanzaboote.settings.secure-boot-enroll or null) != null;

  tool = pkgs.writeShellApplication {
    name = "trust-secureboot";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.openssl
      pkgs.sbctl
      pkgs.sbsigntool
    ];
    text = ''
      pki=${lib.escapeShellArg config.boot.lanzaboote.pkiBundle}
      esp=${lib.escapeShellArg config.boot.loader.efi.efiSysMountPoint}

      # `sbctl` sandboxes itself: it may write beside its keys, not elsewhere.
      backups=$pki/backup

      die() {
        echo "trust-secureboot: $*" >&2
        exit 1
      }

      enforced() {
        local var=/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c
        [ "$(od -An -t u1 -j 4 -N 1 "$var" 2> /dev/null | tr -d ' ')" = 1 ]
      }

      # Whether the certificate that signs the boot files is in the firmware.
      firmware_has_key() {
        local cert db=/sys/firmware/efi/efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f
        cert=$(openssl x509 -in "$pki/keys/db/db.pem" -outform der | od -An -v -tx1 | tr -d ' \n')
        [[ $(od -An -v -tx1 "$db" | tr -d ' \n') == *"$cert"* ]]
      }

      # What an operator may do next depends on how far a failed run got.
      stage=""
      on_exit() {
        local status=$?
        [ "$status" != 0 ] || return 0
        case "$stage" in
          keys)
            echo "trust-secureboot: the key change failed. Do not run 'trust-secureboot resign'." \
              "The previous keys are in $backup." >&2
            ;;
          files)
            echo "trust-secureboot: the boot files are not finished: do not reboot," \
              "run 'trust-secureboot resign'" >&2
            ;;
        esac
      }
      trap on_exit EXIT

      # Installing the boot loader signs every boot file that lacks a signature
      # of the current key. `rotate-keys` alone does not: `sbctl` only knows the
      # files in its own database.
      resign() {
        stage=files
        /nix/var/nix/profiles/system/bin/switch-to-configuration boot

        shopt -s nullglob
        stubs=("$esp"/EFI/Linux/*.efi)
        [ "''${#stubs[@]}" -gt 0 ] || die "no boot image in $esp/EFI/Linux"
        for file in "$esp"/EFI/BOOT/BOOT*.EFI "$esp"/EFI/systemd/systemd-boot*.efi "''${stubs[@]}"; do
          sbverify --cert "$pki/keys/db/db.pem" "$file" > /dev/null 2>&1 ||
            die "$file is not signed with the current key"
        done
      ${lib.optionalString enrolls ''

        # For firmware that is reset to setup mode: with older keys there, the
        # node would no longer boot.
        ${lib.getExe exportKeys} "$esp"
      ''}}

      case "''${1:-}" in
        rotate)
          # The old keys sign the change, so the firmware has to hold them.
          enforced ||
            die "Secure Boot is not enforced: the firmware does not hold the keys to replace"
          firmware_has_key ||
            die "the firmware does not hold the key in $pki: nothing was changed"

          # Not `sbctl`'s default under /var/tmp, where another user could make
          # the directory first and read or swap the keys.
          install -d -m 0700 "$backups"
          backup=$(mktemp -d "$backups/before-rotation-XXXXXXXX")
          stage=keys
          sbctl rotate-keys --backup-dir "$backup"
          resign
          echo "rotated; the next boot asks for the recovery passphrase, then run 'trust-disk enroll'."
          echo "Remove $backups, which holds the old private keys, once the node has booted."
          ;;
        resign)
          resign
          echo "boot files signed"
          if enforced && ! firmware_has_key; then
            echo "warning: the firmware does not hold this key and will refuse these boot files" \
              "until its keys are cleared" >&2
          fi
          ;;
        *)
          die "usage: trust-secureboot rotate|resign"
          ;;
      esac
    '';
  };
in
{
  boot.loader.systemd-boot.enable = lib.mkForce false;
  boot.loader.efi.canTouchEfiVariables = true;
  # Rotating the Secure Boot keys happens on the host.
  environment.systemPackages = [
    pkgs.sbctl
    tool
  ];

  boot.lanzaboote = {
    enable = true;
    # Created on the host with `sbctl` during provisioning.
    pkiBundle = "/var/lib/sbctl";
    # `systemd-boot` enrols the keys it finds on the boot partition into firmware
    # in setup mode, without asking. The installer puts them there.
    settings.secure-boot-enroll = "force";
  };
}
