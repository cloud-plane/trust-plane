---
title: "Development: Continuous Integration"
linkTitle: "CI"
weight: 5
---

Two workflows live in `.github/workflows/`: `ci.yml` (build and test) and
`docs.yml` (documentation, below).

## ci.yml

Runs on pushes to `main` and on every PR, in **sequential** jobs that mirror the verification checklist (they share one
GitHub Actions cache key; parallel jobs race on it and hit the cache API rate
limit):

- **`commits`** (pull requests only): lints every commit message with
  [committed](https://github.com/crate-ci/committed), configured in
  `committed.toml` (Conventional Commits).
- **`nix-checks`**: `pre-commit run --all-files` (typos, nixfmt, shellcheck),
  nixfmt, `nix flake check --no-build`, build `.#trust-tpm-tools`, shellcheck
  the tools, build the host-side protocol checks `bao-init-pgp`,
  `bao-operator-listener`, `bao-pgp-key-types`, `trust-ops-e2e`,
  `virtual-card`, `trust-ops-tier0-offline` and `trust-ops-tier0-ca` (no VM)
  and the `trust-ops` package (`cargo test` runs in the builds; the last two
  checks are where `trust-ops-tier0` and the card crate are tested), evaluate
  the colmena hive.
- **`host-closures`**: build all three `nixosConfigurations.*` toplevels
  (includes the lanzaboote boot closure).
- **`vm-tests`**: `nix build` of the VM tests in `checks.x86_64-linux.*`,
  **one at a time** (building a check runs its test driver), on a KVM-enabled
  runner; fails fast if KVM is unavailable. Sequential because the hosted
  runner (4 vCPU / 16 GiB) cannot hold all their VMs at once. Each check is
  retried once, because the test driver's virtio console can transiently stall
  on nested KVM.

Nix is installed by `DeterminateSystems/nix-installer-action`, which also
configures the runner for KVM (exporting `DETERMINATE_NIX_KVM`);
`DeterminateSystems/magic-nix-cache-action` shares store paths between runs via
the GitHub Actions cache. Both are pinned to tags and kept current by
Dependabot (`.github/dependabot.yml`), which also opens weekly PRs for the
`flake.lock` inputs (`nixpkgs`, `lanzaboote`, `colmena`).

## docs.yml

Separate so documentation does not wait for the slow Nix jobs and Pages
deployment is independent of VM tests. Runs on pushes to `main` and on every PR
(the lint also checks design references in the code):

- **`build`**: `docs-lint`, then `nix build .#docs`; on `main` it uploads the
  site as the Pages artifact.
- **`deploy`** (only on pushes to `main`): publish to GitHub Pages. Requires
  Pages to be enabled with source "GitHub Actions".

It does not use `magic-nix-cache`: a second concurrent writer would bring back
the cache API rate-limit race that makes the `ci.yml` jobs sequential. The docs
build only needs paths from `cache.nixos.org`.
