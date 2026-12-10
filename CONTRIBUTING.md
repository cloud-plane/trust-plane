# Contributing to trust-plane

trust-plane is a NixOS flake for the root-of-trust perimeter: OpenBao, SPIRE,
TPM-bound unseal and the admin access baseline, proven by NixOS VM tests. The
full developer guide is in [`docs/development/`](docs/development/overview.md);
the design rationale is in [`docs/`](docs/index.md). This file is the short
version.

## Quick start

```
nix develop                                      # tooling + enables the pre-commit hook
nix flake check --no-build                       # evaluate every output
nix build -L .#checks.x86_64-linux.tpm-seal      # build AND run a VM test
nix run .#docs-serve                             # live documentation preview
nix build .#docs                                 # documentation site
nix build -L .#playground                        # interactive VM playground
```

VM tests need KVM to run at a reasonable speed. Everything is x86_64-linux for
hosts and checks.

### Pre-commit hook

`nix develop` installs a [pre-commit](https://pre-commit.com) hook from
[`.pre-commit-config.yaml`](.pre-commit-config.yaml). On every commit it checks
the staged files only:

- whitespace errors and leftover conflict markers (`git diff --check`)
- `nixfmt --check` on `*.nix`
- `shellcheck` on shell scripts
- `typos` on text files

The hook uses the tools from the devShell, so commit from inside `nix develop`
(or use direnv); from a plain shell it fails with `Executable ... not found`.
Run it on the whole tree with `pre-commit run --all-files`. Slower checks (flake
check, builds, VM tests) are left to CI. In an emergency, skip the hook with
`git commit --no-verify`.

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

## Commit messages

Commits follow [Conventional Commits](https://www.conventionalcommits.org/):
`type(scope): description`, with a subject of at most 72 characters, no trailing
period and an imperative verb ("add", not "added"). Allowed types are listed in
[`committed.toml`](committed.toml). CI lints every commit of a pull request with
[committed](https://github.com/crate-ci/committed); check locally with
`committed origin/main..HEAD`.

## Sign your commits (DCO)

Every commit must carry a `Signed-off-by` trailer, certifying that you wrote the
change or otherwise have the right to submit it under the project's Apache-2.0
license, as defined by the
[Developer Certificate of Origin](https://developercertificate.org/) (DCO).

Add it with `-s`:

```
git commit -s -m "feat: add the thing"
```

This appends `Signed-off-by: Your Name <you@example.com>`, using your
`user.name` and `user.email` from git config. The name must be your real name
and the address one you can be reached at; no anonymous or pseudonymous
sign-offs. To fix commits that lack it: `git commit --amend -s` for the last
one, or `git rebase --signoff main` for a branch.

Sign-off is not a cryptographic signature (`-S`); the two are independent.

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
