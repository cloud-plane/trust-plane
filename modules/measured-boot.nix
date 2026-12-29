# SPDX-License-Identifier: Apache-2.0
#
# Boot chain of a trust-plane host (design 4.3): a lanzaboote UKI under Secure
# Boot. Shared by the Tier 1 profile and the `secure-boot` VM test, so that the
# test boots the settings the hosts run. Requires the lanzaboote module.
{ lib, pkgs, ... }:
{
  boot.loader.systemd-boot.enable = lib.mkForce false;
  boot.loader.efi.canTouchEfiVariables = true;
  # Rotating the Secure Boot keys happens on the host.
  environment.systemPackages = [ pkgs.sbctl ];

  boot.lanzaboote = {
    enable = true;
    # Created on the host with `sbctl` during provisioning.
    pkiBundle = "/var/lib/sbctl";
    # `systemd-boot` enrols the keys it finds on the boot partition into firmware
    # in setup mode, without asking. The installer puts them there.
    settings.secure-boot-enroll = "force";
  };
}
