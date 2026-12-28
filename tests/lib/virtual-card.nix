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
{
  imports = [ ../../pkgs/virtual-card/pcscd.nix ];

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
