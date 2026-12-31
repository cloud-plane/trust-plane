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
        inherit (lab) bootstrapNode;
        nodes = builtins.mapAttrs (_: node: { inherit (node) address; }) lab.nodes;
        extraModules = [
          ./site.nix
          ./hardware.nix
        ];
      };
      pkgs = nixpkgs.legacyPackages.x86_64-linux;

      # The Tier 1 roster (design 12.5), from the fleet and the operators that
      # `trust-lab roster` and `tier0` made. The CA is pinned once the root has signed.
      inventory = trust-plane.lib.mkInventory {
        inherit pkgs fleet;
        rootOfTrust = "trust-lab";
        site = "lab";
        env = "dev";
        threshold = 2;
        operators = builtins.mapAttrs (name: o: {
          role = "custodian";
          inherit (o) fingerprint cardSerial;
          publicKey = ./operators + "/${name}.asc";
        }) lab.operators;
        apiCa = if builtins.pathExists ./pki/root.pem then ./pki/root.pem else null;
        committed = ./roster/roster.json;
      };

      # What the root OpenBao must hold (design 4.5 step 7): the baseline from
      # the fleet, and the intermediates the offline root has signed so far.
      baoConfig = trust-plane.lib.mkBaoConfig {
        inherit pkgs fleet;
        transportCa = ./pki/transport-ca.pem;
        issuers = nixpkgs.lib.filterAttrs (_: builtins.pathExists) {
          pki-etcd = ./pki/pki-etcd.pem;
          pki-db = ./pki/pki-db.pem;
          pki-spire = ./pki/pki-spire.pem;
        };
        identities =
          if builtins.pathExists ./pki/identities then
            {
              admins.alice = {
                certificate = ./pki/identities/alice.pem;
                operator = true;
              };
              ci = ./pki/identities/ci.pem;
              emergency = ./pki/identities/emergency.pem;
            }
          else
            null;
        modules = [ ./bao.nix ];
        committed = ./roster/bao.json;
      };
    in
    {
      inherit (fleet) nixosConfigurations;

      checks.x86_64-linux.roster = inventory.check;
      packages.x86_64-linux.write-roster = inventory.write;
      checks.x86_64-linux.bao-config = baoConfig.check;
      packages.x86_64-linux.write-bao-config = baoConfig.write;
      packages.x86_64-linux.trust-ops = trust-plane.packages.x86_64-linux.trust-ops;
      # What `pull` serves the site repository with, and signs the cache with.
      packages.x86_64-linux.openssh = pkgs.openssh;
      # What `install` runs, at the version trust-plane pins.
      packages.x86_64-linux.nixos-anywhere = pkgs.nixos-anywhere;
      # The dev build of the offline tool, for `--degraded`, as
      # the lab host is no ceremony host. Never use it for real keys.
      packages.x86_64-linux.trust-ops-tier0-dev = pkgs.callPackage "${trust-plane}/pkgs/trust-ops" {
        crate = "trust-ops-tier0";
        dev = true;
      };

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
