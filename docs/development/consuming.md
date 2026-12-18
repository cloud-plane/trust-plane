---
title: "Development: Consuming trust-plane"
linkTitle: "Consuming"
weight: 7
---

trust-plane is meant to be an **upstream** flake. A site repository (the
downstream) pins it as an input and supplies everything site-specific: node
names and addresses, hardware, administrators and their FIDO2 keys, management
networks, TLS material paths. The upstream owns the modules, the Tier 1
baseline and the fleet builder.

## What upstream exports

| Output                      | Purpose                                                                                                                                     |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `nixosModules.default`      | The `trust.*` option set (all six modules). Enables nothing by itself                                                                       |
| `nixosModules.<component>`  | Each module on its own (`tpm-unseal`, `openbao-root`, `spire-db`, `spire`, `admin-access`, `trust-common`)                                  |
| `nixosModules.tier1`        | The Tier 1 baseline: enables every service with the standard TLS and ceremony paths, lanzaboote, no swap, the `deploy` account and sudo rule |
| `lib.mkFleet`               | Builds `nixosConfigurations` and a colmena hive definition from a node description                                                          |
| `templates.fleet`           | A skeleton downstream flake                                                                                                                 |

`nixosModules.tier1` sets no site data. It does not declare administrators or
the bastion network; you must set `trust.adminAccess.users` and
`trust.adminAccess.bastionSources` yourself (`bastionSources` has no default, so
evaluation fails without it).

## Start a downstream repository

```bash
mkdir my-fleet && cd my-fleet
nix flake init -t github:cloud-plane/trust-plane#fleet
git init && git add -A
```

The template contains:

| File                      | What you edit                                                                    |
| ------------------------- | -------------------------------------------------------------------------------- |
| `flake.nix`               | The node list: name, management `address`, per-node `modules`                    |
| `site.nix`                | Administrators (`role`, FIDO2 `sshKeys`), `bastionSources`, deploy key           |
| `hardware/<node>.nix`     | Each machine's `nixos-generate-config` output (replace the placeholders)        |

Then, as in this repository:

```bash
nix build .#nixosConfigurations.trust-node-01.config.system.build.toplevel
colmena apply --on @tier1      # from the CI runner only (design 7.5)
```

## `lib.mkFleet`

```nix
trust-plane.lib.mkFleet {
  nodes = {
    trust-node-01 = { address = "10.0.0.11"; modules = [ ./hw/01.nix ]; tags = [ "dc1" ]; };
    # ...
  };
  extraModules = [ ./site.nix ];      # applied to every node
  system = "x86_64-linux";            # default
  bootstrapNode = "trust-node-01";    # default: first node by name
  includeTier1Profile = true;         # default; false = bring your own baseline
  deployUser = "deploy";              # colmena targetUser
  operatorTrustFile = null;           # pinned operator pool; non-null enables the operator listener
}
```

It returns `{ names, nixosConfigurations, colmena }`. Per node it merges the
module bundle, lanzaboote, the tier1 profile, the generated per-node settings
(`networking.hostName`, `trust.tier1Nodes`, `trust.openbaoRoot.joinPeers`,
`trust.spireDb.nodes` from the addresses), then your `extraModules`, then that
node's `modules`. Feed `colmena` to `colmena.lib.makeHive` in your flake.

Rules of thumb:

- Override upstream defaults with plain assignments or `lib.mkForce`. Upstream
  baseline values that you are expected to change use `lib.mkDefault`
  (`system.stateVersion`).
- Keep one nixpkgs: `inputs.nixpkgs.follows = "trust-plane/nixpkgs"`, as the
  template does.
- Never commit secrets. Ceremony and TLS material stay in host paths under
  `/var/lib/trust`; the downstream only names those paths.
- Run the upstream VM tests against a new trust-plane revision before bumping
  the pin; the downstream repository only needs to evaluate and build its hosts.

## `lib.mkOperatorTrust`

Builds the pinned operator pool for the optional operator listener (design
12.9) from the roster and the operators' public certificates:

```nix
operatorTrustFile = trust-plane.lib.mkOperatorTrust {
  inherit pkgs;
  manifest = ./manifest.json;             # a checked-in file
  certs = { alice = ./operators/alice.pem; bob = ./operators/bob.pem; };
};
```

The manifest is read at evaluation time, so pass a checked-in file or an
already-parsed attrset, not a derivation output (that would be import from
derivation, which `nix flake check --no-build` cannot evaluate).

Each certificate must match its `operator_cert_sha256` pin (sha256 of the DER)
and must be a leaf, or the build fails. A pin without a certificate, a
certificate without a pin, and a roster with no pinned operator fail at
evaluation. Operators without a pin are not enrolled yet and stay out of the
pool. Removing an operator from the roster and redeploying revokes them.

## The reference fleet

This repository uses `lib.mkFleet` itself: `hosts/default.nix` declares the
three placeholder nodes and passes `hosts/hardware-placeholder.nix` and
`hosts/site-placeholder.nix` (the `alice`/`bob` accounts and bastion network)
as `extraModules`. It is the worked example, and CI builds it.
