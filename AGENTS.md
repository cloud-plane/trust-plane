# Agent instructions

trust-plane is a NixOS flake for the root-of-trust perimeter: OpenBao, SPIRE,
TPM-bound unseal and the admin access baseline, proven by NixOS VM tests.

Read [CONTRIBUTING.md](CONTRIBUTING.md) first: it is the source of truth for
the workflow, conventions and verification steps. The full developer guide is in
[`docs/development/`](docs/development/overview.md); design rationale is in
[`docs/`](docs/index.md).

## Essentials

- Work inside `nix develop`. It provides every tool and installs the
  pre-commit hook; outside it the hook fails with `Executable ... not found`.
- Verify in order: `nix fmt -- --check $(git ls-files '*.nix')`,
  `nix flake check --no-build`, `nix build .#checks.x86_64-linux.docs-lint`,
  then build what you touched and re-run the relevant VM checks (building a
  check runs it). VM tests need KVM.
- Hosts and checks are x86_64-linux only.
- Flakes only see tracked files: `git add -N` new files before evaluating or
  building, or Nix will not find them.
- Code comments cite design sections by number ("design 4.3"); `docs-lint`
  checks that they exist. `docs/development/` must not use numbered headings.

## Commits

- Conventional Commits (`type(scope): description`, subject at most 72
  characters, imperative, no trailing period); linted by `committed`
  (`committed.toml`).
- Every commit needs a DCO sign-off: use `git commit -s`.
- Do not push, open pull requests or force-push unless asked.

## Don't

- Commit secrets. Ceremony and TLS material live under `/var/lib/trust` on
  the hosts.
- Edit `docs/` to fit mdBook: `book/stage.sh` rewrites a staged copy, `docs/`
  stays Hugo-flavoured.
- Add behaviour without a VM test, or change test status without updating
  `docs/ROADMAP.md`.
