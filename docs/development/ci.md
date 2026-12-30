---
title: "Development: Continuous Integration"
linkTitle: "CI"
weight: 5
---

Two workflows live in `.github/workflows/`: `ci.yml` (build and test) and
`docs.yml` (documentation, below).

## ci.yml

Runs on pushes to `main`, on every PR and in the merge queue, in **sequential**
jobs that mirror the verification checklist:

- **`commits`** (pull requests only): lints every commit message with
  [committed](https://github.com/crate-ci/committed), configured in
  `committed.toml` (Conventional Commits).
- **`nix-checks`**: `pre-commit run --all-files` (typos, nixfmt, shellcheck),
  nixfmt, `nix flake check --no-build`, build `.#trust-tpm-tools`, shellcheck
  the tools, build the host-side protocol checks `bao-init-pgp`,
  `bao-operator-listener`, `bao-pgp-key-types`, `trust-ops-e2e`, `virtual-card`,
  `trust-ops-tier0-offline` and `trust-ops-tier0-ca` (no VM) and the `trust-ops`
  package (`cargo test` runs in the builds; the last two checks are where
  `trust-ops-tier0` and the card crate are tested), evaluate the colmena hive.
- **`host-closures`**: build all three `nixosConfigurations.*` toplevels
  (includes the lanzaboote boot closure).
- **`vm-tests`**: `nix build` of the VM tests in `checks.x86_64-linux.*`, **one
  at a time** (building a check runs its test driver), on a KVM-enabled runner;
  fails fast if KVM is unavailable. Sequential because the hosted runner (4 vCPU
  / 16 GiB) cannot hold all their VMs at once. Each check is retried once,
  because the test driver's virtio console can transiently stall on nested KVM.

Nix is installed by `cachix/install-nix-action`, which also configures the
runner for KVM; `nix-community/cache-nix-action` shares store paths between runs
via the GitHub Actions cache. The installer must stay upstream Nix: the cache
action cannot merge the store database of Determinate Nix. Action versions are
locked to commits in `.github/workflows/actions.lock` (update it with
`gh actions-lock`). Dependabot (`.github/dependabot.yml`) opens weekly PRs for
the actions and for the `flake.lock` inputs (`nixpkgs`, `lanzaboote`,
`colmena`).

### Cache

`/nix` is cached as one entry, `nix-v2-Linux-<commit>`, to stay within the 10 GB
that GitHub gives a repository:

- Only the `vm-tests` job of a push to `main` saves it. Every other job and
  event restores the newest one.
- After that, the `purge-cache` job deletes the entries older than the new one.
  It is the only job that may delete caches (`actions: write`).
- Before saving, it collects garbage down to what is rooted: the VM test drivers
  and results, the other checks, the host closures, the packages and the dev
  shell. Compilers that only built those are dropped, so a PR that changes Rust
  code fetches the toolchain and compiles the changed packages again.
- A run on `main` is not cancelled by the next push, so that it can save.

## docs.yml

Separate so documentation does not wait for the slow Nix jobs and Pages
deployment is independent of VM tests. Runs on pushes to `main` and on every PR
(the lint also checks design references in the code):

- **`build`**: `docs-lint`, then `nix build .#docs`; on `main` it uploads the
  site as the Pages artifact.
- **`deploy`** (only on pushes to `main`): publish to GitHub Pages. Requires
  Pages to be enabled with source "GitHub Actions".

It uses no Actions cache: the docs build only needs paths from
`cache.nixos.org`.
