---
title: "Development: Extending the Project"
linkTitle: "Extending"
weight: 6
---

## Adding a module

1. Create `modules/<name>.nix` with `options.trust.<name>.*` + a
   `config = lib.mkIf cfg.enable { ... }` block; keep it importable standalone
   (no imports of sibling modules).
2. Add it to `modules/default.nix` imports and to `nixosModules` in `flake.nix`.
3. Wire it into `modules/tier1-profile.nix` (or a host file) with real values.
4. Add a VM test under `tests/` that imports `self.nixosModules.default` and
   exercises the new option; export it from `tests/default.nix` (it becomes a
   check on x86_64).
5. Update the layout table in `README.md`. The options reference regenerates
   itself.

## Adding a host

1. Add the name and address to `addresses` in `hosts/default.nix` (the address
   also feeds `trust.spireDb.nodes`). Downstream repositories add it to the
   `nodes` of their `lib.mkFleet` call instead; see
   [Consuming](../consuming/).
2. Replace `hosts/hardware-placeholder.nix` usage with the machine's generated
   hardware config (keep `mkDefault` so the placeholder keeps working for new
   machines).
3. Build `.#nixosConfigurations.<name>.config.system.build.toplevel`.
4. The colmena hive picks the node up automatically (same `modulesFor`).

## Conventions

- Apache-2.0 header on every source file (`# SPDX-License-Identifier`).
- Nix files must pass the flake's `formatter` (nixfmt 1.x).
- Shell scripts in `pkgs/trust-tpm-tools` must stay shellcheck-clean;
  `common.sh` is inlined into every tool, so keep it self-contained.
- Secrets: nothing secret in the repo or in sops-nix; ceremony material and TLS
  material live in host paths under `/var/lib/trust` (see design 4.1). The
  `alice`/`bob` accounts and `10.0.0.11-13` addresses in
  `hosts/site-placeholder.nix` / `hosts/default.nix` are placeholders to replace.
- Code comments cite design sections by number (for example "design 4.3");
  keep them accurate when renumbering. The docs lint enforces it.
- `result`/`result-*` are gitignored build-output symlinks.
