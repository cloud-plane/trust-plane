# SPDX-License-Identifier: Apache-2.0
#
# Simulated downstream repository of the dev lab. `trust-lab` copies this
# directory out of the tree, fills in `@trustPlane@` and writes `lab.json`.
{
  description = "trust-plane dev lab site";

  inputs.trust-plane.url = "@trustPlane@";

  outputs =
    { trust-plane, ... }:
    let
      lab = builtins.fromJSON (builtins.readFile ./lab.json);
      inherit (trust-plane.inputs) nixpkgs;
      fleet = trust-plane.lib.mkFleet {
        nodes = builtins.mapAttrs (_: node: { inherit (node) address; }) lab.nodes;
        extraModules = [
          ./site.nix
          ./hardware.nix
        ];
      };
    in
    {
      inherit (fleet) nixosConfigurations;

      packages.x86_64-linux.installer =
        (nixpkgs.lib.nixosSystem {
          system = "x86_64-linux";
          modules = [
            (
              { modulesPath, pkgs, ... }:
              {
                imports = [ "${modulesPath}/installer/cd-dvd/installation-cd-minimal.nix" ];
                boot.kernelParams = [ "console=ttyS0,115200" ];
                isoImage.squashfsCompression = "zstd -Xcompression-level 3";
                services.openssh.enable = true;
                users.users.root.openssh.authorizedKeys.keys = [ lab.automationKey ];
                environment.systemPackages = [
                  pkgs.gptfdisk
                  pkgs.sbctl
                ];
              }
            )
          ];
        }).config.system.build.isoImage;
    };
}
