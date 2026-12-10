# SPDX-License-Identifier: Apache-2.0
#
# Reference Tier 1 fleet with placeholder site data. Reused by
# `nixosConfigurations`, the colmena hive and the docs. Downstream repositories
# do the same with `lib.mkFleet` (see `templates/fleet`).
{
  lib,
  inputs,
  self,
}:
let
  mkFleet = import ../lib/mkFleet.nix { inherit lib inputs self; };

  # Placeholder addressing; replace with the real management network.
  addresses = {
    trust-node-01 = "10.0.0.11";
    trust-node-02 = "10.0.0.12";
    trust-node-03 = "10.0.0.13";
  };
in
mkFleet {
  nodes = lib.mapAttrs (_: address: { inherit address; }) addresses;
  extraModules = [
    ./hardware-placeholder.nix
    ./site-placeholder.nix
  ];
}
