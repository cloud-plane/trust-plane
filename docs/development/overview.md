---
title: "Development: Overview and Workflow"
linkTitle: "Development"
weight: 1
---

trust-plane is a **NixOS flake** that implements the root-of-trust perimeter:

- a single root **OpenBao** Raft cluster on three bare-metal Tier 1 nodes,
- **SPIRE** server (workload identity) backed by a **PostgreSQL/Patroni/etcd**
  datastore that lives inside the trust boundary,
- **TPM-bound unseal**: the OpenBao unseal key is sealed to each node's TPM and
  released only for the right measured-boot PCR state, with a runtime lock PCR,
- an **admin access baseline** (named accounts, key-only SSH, bastion-only
  sources, sudo allowlists, audit),
- **VM tests** that prove the above end to end on swtpm.

Everything is declarative Nix. The flake is the single entry point: hosts,
packages, tests, docs and deployment metadata are all attributes of it.

This section is the developer guide. For the _why_ (security goals, perimeters,
ceremonies) read the design documents ([index](../)).

| Page                         | Content                                                          |
| ---------------------------- | ---------------------------------------------------------------- |
| [Repository](../repository/) | Repository map, flake inputs, how modules and hosts are merged   |
| [TPM tools](../tpm-tools/)   | The `trust-tpm-*` shell tools and their runtime contract         |
| [Testing](../testing/)       | NixOS VM tests and the interactive playground                    |
| [CI](../ci/)                 | GitHub Actions jobs                                              |
| [Extending](../extending/)   | Adding a module or a host; code conventions                      |
| [Documentation](../docs/)    | How this site is built; adding chapters                          |

## Setup

```
nix develop                     # nixfmt, statix, deadnix, tpm2-tools, swtpm, pre-commit,
                                # openbao, jq, openssl, age, ssss, shellcheck,
                                # colmena
```

Entering the shell also installs the pre-commit hook
(`pre-commit install`), configured in `.pre-commit-config.yaml`. It checks
staged files only: whitespace errors, `nixfmt --check` on `*.nix`, `typos` and
`shellcheck` on `*.sh`. The slower checks stay in CI. Run it on everything with
`pre-commit run --all-files`. Bypass in an emergency with `git commit --no-verify`.

## Everyday commands

```
nix flake check --no-build      # evaluate every output (fast, no builds)
nix fmt -- --check <files>      # nixfmt (the flake's formatter); plain
                                # `nix fmt -- <files>` reformats in place
nix build .#                    # default package = trust-tpm-tools
nix build .#trust-tpm-tools
nix build -L .#checks.x86_64-linux.tpm-seal      # builds AND runs the VM test
nix build -L .#checks.x86_64-linux.admin-access
nix build -L .#checks.x86_64-linux.bao-cluster
nix build .#nixosConfigurations.trust-node-01.config.system.build.toplevel
                                                  # a full host closure
                                                  # (NOT .#nixosConfigurations.X;
                                                  # nix build can't address the
                                                  # configuration attr directly)
nix eval .#colmenaHive.deploymentConfig --json   # inspect the deployment hive
nix run .#docs-serve                              # live documentation preview
nix build .#docs                                  # this documentation site
nix build -L .#playground                         # interactive VM driver
```

VM tests boot QEMU VMs and need **KVM** to run at a reasonable speed (they
work under TCG, slowly). A passing check takes a few minutes on KVM.

## Verifying a change

Run, in order:

1. `nix fmt -- --check $(git ls-files '*.nix')`: formatting,
2. `nix flake check --no-build`: all outputs still evaluate,
3. `nix build .#checks.x86_64-linux.docs-lint`: design references and links,
4. build the package(s) you touched,
5. re-run the relevant VM check(s) (building a check runs it),
6. if you touched `hosts/` or a host-facing module: build all three
   `nixosConfigurations.*.config.system.build.toplevel`,
7. update `docs/ROADMAP.md` test-status if test behaviour changed.

Content-addressing note: a VM test only re-runs when its derivation input hash
changes. Whitespace-only edits to evaluated code do **not** change derivation
hashes, so "build was a no-op" is valid evidence the existing test result still
applies to the tree.

## Status and known gaps

See the roadmap (`docs/ROADMAP.md`) for the authoritative list. At the time of
writing:

- `tpm-seal`, `admin-access`, `bao-cluster`: passing (part of `checks`).
- `secure-boot`: passing (part of `checks`).
- `trust.spire` / `trust.spireDb`: evaluate and build into the host closures,
  but have no VM test yet.
- Signed PCR 11 policy (`PolicyAuthorize`) is not implemented; `policyPcrs` is
  a plain PCR list (7 on hosts and in `secure-boot`, 13 in the other VM tests).
