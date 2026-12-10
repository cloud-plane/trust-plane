# SPDX-License-Identifier: Apache-2.0
{
  description = "Site fleet built on trust-plane";

  inputs = {
    trust-plane.url = "github:cloud-plane/trust-plane";
    # One nixpkgs in the graph.
    nixpkgs.follows = "trust-plane/nixpkgs";
    colmena.follows = "trust-plane/colmena";
  };

  outputs =
    { trust-plane, colmena, ... }:
    let
      fleet = trust-plane.lib.mkFleet {
        nodes = {
          trust-node-01 = {
            address = "10.0.0.11";
            modules = [ ./hardware/trust-node-01.nix ];
          };
          trust-node-02 = {
            address = "10.0.0.12";
            modules = [ ./hardware/trust-node-02.nix ];
          };
          trust-node-03 = {
            address = "10.0.0.13";
            modules = [ ./hardware/trust-node-03.nix ];
          };
        };
        extraModules = [ ./site.nix ];
      };
    in
    {
      nixosConfigurations = fleet.nixosConfigurations;
      colmenaHive = colmena.lib.makeHive fleet.colmena;
    };
}
