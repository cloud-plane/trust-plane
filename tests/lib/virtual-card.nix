# SPDX-License-Identifier: Apache-2.0
#
# A test machine with one virtual card: Nitrokey's OpenPGP and PIV applets
# (pkgs/virtual-card) behind `vpcd`, in the real `pcscd`.
{ pkgs, ... }:
let
  virtualCard = pkgs.callPackage ../../pkgs/virtual-card { };
  tier0 = pkgs.callPackage ../../pkgs/trust-ops {
    crate = "trust-ops-tier0";
    dev = true;
  };
  python = pkgs.python3.withPackages (p: [
    p.pyscard
    p.cryptography
  ]);
in
{ config, lib, ... }:
{
  services.pcscd = {
    enable = true;
    # vpcd is not hotpluggable and installs outside `pcsc/drivers`, so it
    # is named by its reader configuration instead of `plugins`
    readerConfigs = [ (builtins.readFile "${pkgs.vsmartcard-vpcd}/etc/reader.conf.d/vpcd") ];
  };
  # without `-x`: the virtual card's connection does not count as a client,
  # so an idle pcscd would exit under it
  systemd.services.pcscd = {
    wantedBy = [ "multi-user.target" ];
    serviceConfig.ExecStart = lib.mkForce [
      ""
      "${lib.getExe config.services.pcscd.package} -f -c /etc/reader.conf"
    ];
  };

  systemd.services.virtual-card = {
    wantedBy = [ "multi-user.target" ];
    after = [ "pcscd.service" ];
    requires = [ "pcscd.service" ];
    serviceConfig = {
      ExecStart = "${virtualCard}/bin/virtual-card c0ffee01";
      Restart = "on-failure";
      RestartSec = 1;
    };
  };

  environment.systemPackages = [
    pkgs.gnupg
    pkgs.jq
    python
    tier0
    virtualCard
  ];
}
