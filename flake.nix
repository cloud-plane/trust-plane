# SPDX-License-Identifier: Apache-2.0
{
  description = "Root of trust: NixOS modules, hosts and VM tests for the trust plane";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

    # Measured boot / Secure Boot for the Tier 1 and Tier 2 hosts.
    lanzaboote = {
      url = "github:nix-community/lanzaboote";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # Disk layout of a node, installed with nixos-anywhere (design 4.3).
    disko = {
      url = "github:nix-community/disko";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # Pull deployment, the node's agent (design 7.5). Not in nixpkgs.
    comin = {
      url = "github:nlewo/comin/v0.15.0";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # Fleet deployment by push (design 7.5).
    colmena = {
      url = "github:zhaofengli/colmena";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    inputs@{
      self,
      nixpkgs,
      lanzaboote,
      disko,
      colmena,
      comin,
      ...
    }:
    let
      lib = nixpkgs.lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # Fleet definition shared by nixosConfigurations and the colmena hive.
      fleet = import ./hosts { inherit lib inputs self; };

      docsFor =
        system:
        import ./book {
          inherit self lib;
          pkgs = nixpkgs.legacyPackages.${system};
        };

      allTests =
        system:
        import ./tests {
          inherit self lib;
          pkgs = nixpkgs.legacyPackages.${system};
        };
    in
    {
      # --- Reusable modules -------------------------------------------------
      nixosModules = {
        default = ./modules;
        trust-common = ./modules/trust-common.nix;
        tpm-unseal = ./modules/tpm-unseal.nix;
        openbao-root = ./modules/openbao-root.nix;
        node-certs = ./modules/node-certs.nix;
        disk-encryption = ./modules/disk-encryption.nix;
        node-tls = ./modules/node-tls.nix;
        disk-layout.imports = [
          disko.nixosModules.disko
          ./modules/disk-layout.nix
        ];
        spire-db = ./modules/spire-db.nix;
        pull = {
          # imported by `tier1` and by `mkFleet`
          key = "trust-plane#nixosModules.pull";
          imports = [
            comin.nixosModules.comin
            ./modules/pull.nix
          ];
        };
        spire = ./modules/spire.nix;
        admin-access = ./modules/admin-access.nix;
        # Tier 1 baseline (enables all services); needs the lanzaboote module.
        tier1.imports = [
          self.nixosModules.pull
          ./modules/tier1-profile.nix
        ];
      };

      # --- For downstream repositories ---------------------------------------
      # `lib.mkFleet { nodes, extraModules, ... }`: see docs/development/consuming.md.
      lib.mkFleet = import ./lib/mkFleet.nix { inherit lib self inputs; };
      # `lib.mkOperatorTrust { pkgs, manifest, certs }`: the pinned operator pool.
      lib.mkOperatorTrust = import ./lib/mkOperatorTrust.nix { inherit lib; };
      # `lib.mkInventory { pkgs, fleet, ... }`: the Tier 1 roster derived from the fleet.
      lib.mkInventory = import ./lib/mkInventory.nix { inherit lib; };
      # `lib.mkBaoConfig { pkgs, fleet, ... }`: what the root OpenBao must hold.
      lib.mkBaoConfig = import ./lib/mkBaoConfig.nix { inherit lib; };

      templates.fleet = {
        path = ./templates/fleet;
        description = "Downstream fleet repo consuming trust-plane (hosts, users, keys)";
      };
      templates.default = self.templates.fleet;

      # --- Packages and tools -----------------------------------------------
      packages = forAllSystems (
        pkgs:
        {
          trust-tpm-tools = pkgs.callPackage ./pkgs/trust-tpm-tools { };
          trust-ops = pkgs.callPackage ./pkgs/trust-ops { };
          trust-ops-tier0 = pkgs.callPackage ./pkgs/trust-ops { crate = "trust-ops-tier0"; };
          default = pkgs.callPackage ./pkgs/trust-tpm-tools { };
          docs = (docsFor pkgs.stdenv.hostPlatform.system).site;
        }
        // lib.optionalAttrs (pkgs.stdenv.hostPlatform.system == "x86_64-linux") {
          # Interactive VM playground (not a check): see tests/playground.nix.
          playground = (import ./tests/playground.nix { inherit self lib pkgs; }).driverInteractive;
          # Test and lab only: a file as a smartcard, behind vpcd.
          virtual-card = pkgs.callPackage ./pkgs/virtual-card { };
          # What `lab/card` provisions a virtual card with.
          lab-card-python = pkgs.python3.withPackages (p: [
            p.pyscard
            p.cryptography
          ]);
          # The lab's offline ceremony machine: see docs/development/lab/ceremony.md.
          lab-ceremony =
            (nixpkgs.lib.nixosSystem {
              modules = [
                "${nixpkgs}/nixos/modules/virtualisation/qemu-vm.nix"
                ./lab/ceremony
                {
                  nixpkgs.hostPlatform = "x86_64-linux";
                  networking.hostName = "ceremony";
                  system.stateVersion = "26.11";
                  virtualisation.graphics = false;
                  virtualisation.qemu.networkingOptions = lib.mkForce [ "-nic none" ];
                }
              ];
            }).config.system.build.vm;
        }
      );

      apps = forAllSystems (pkgs: {
        # Live documentation preview: `nix run .#docs-serve`.
        docs-serve = {
          type = "app";
          program =
            lib.getExe
              (import ./book {
                inherit self lib pkgs;
              }).serve;
        };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          # Install .pre-commit-config.yaml as this clone's git hook.
          shellHook = ''
            if [ -f .pre-commit-config.yaml ] && git rev-parse --git-dir > /dev/null 2>&1; then
              pre-commit install > /dev/null
            fi
          '';
          packages =
            with pkgs;
            [
              nixfmt
              statix
              deadnix
              tpm2-tools
              swtpm
              openbao
              jq
              openssl
              age
              ssss
              shellcheck
              pre-commit
              typos
              committed
              cargo
              rustc
              clippy
              pkg-config
              pcsclite
              gnupg
              rustfmt
              nixos-anywhere
            ]
            ++ lib.optional (
              (colmena.packages.${pkgs.stdenv.hostPlatform.system} or { }) ? colmena
            ) colmena.packages.${pkgs.stdenv.hostPlatform.system}.colmena;
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);

      # --- Fleet -------------------------------------------------------------
      nixosConfigurations = fleet.nixosConfigurations;
      colmenaHive = colmena.lib.makeHive fleet.colmena;

      # --- Tests (NixOS VM tests; run with `nix flake check` or `nix build .#checks.<system>.<name>`) ---
      checks = lib.genAttrs [ "x86_64-linux" ] (
        system:
        allTests system
        // {
          docs = self.packages.${system}.docs;
          trust-ops = self.packages.${system}.trust-ops;
          trust-ops-tier0 = self.packages.${system}.trust-ops-tier0;
          docs-lint = (docsFor system).lint;
        }
      );
    };
}
