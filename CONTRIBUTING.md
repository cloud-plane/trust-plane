# Contributing to trust-plane

trust-plane is a NixOS flake for the root-of-trust perimeter: OpenBao, SPIRE,
TPM-bound unseal and the admin access baseline, proven by NixOS VM tests. The
full developer guide is in [`docs/development/`](docs/development/overview.md);
the design rationale is in [`docs/`](docs/index.md). This file is the short
version.

## Quick start

```
nix develop                                      # tooling
nix flake check --no-build                       # evaluate every output
nix build -L .#checks.x86_64-linux.tpm-seal      # build AND run a VM test
nix run .#docs-serve                             # live documentation preview
nix build .#docs                                 # documentation site
nix build -L .#playground                        # interactive VM playground
```

VM tests need KVM to run at a reasonable speed. Everything is x86_64-linux for
hosts and checks.

## Making a change

1. Branch from `main`.
2. Make the change. Where it belongs and how the pieces fit:
   [repository guide](docs/development/repository.md); adding a module or host:
   [extending](docs/development/extending.md).
3. Verify, in order:
   1. `nix fmt -- --check $(git ls-files '*.nix')`
   2. `nix flake check --no-build`
   3. `nix build .#checks.x86_64-linux.docs-lint`
   4. build the packages you touched
   5. re-run the relevant VM checks (building a check runs it)
   6. if you touched `hosts/` or a host-facing module, build all three
      `nixosConfigurations.*.config.system.build.toplevel`
4. Update the documentation that your change affects, including
   `docs/ROADMAP.md` when test status changes.
5. Open a pull request. CI repeats these steps
   ([CI](docs/development/ci.md)).

## Conventions

- Apache-2.0 header (`# SPDX-License-Identifier`) on every source file.
- Nix passes `nix fmt` (nixfmt 1.x); shell scripts stay shellcheck-clean.
- No secrets in the repository. Ceremony and TLS material live under
  `/var/lib/trust` on the hosts (design 4.1).
- Code comments cite design sections by number ("design 4.3"). Keep them
  accurate; `docs-lint` checks them.
- New behaviour comes with a VM test.

## Documentation

Sources are Markdown under `docs/`; `book/` builds the site with mdBook. Add new
pages to `book/SUMMARY.md`. Details: [documentation guide](docs/development/docs.md).
