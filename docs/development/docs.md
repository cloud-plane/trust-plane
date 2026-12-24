---
title: "Development: Building the Documentation"
linkTitle: "Documentation"
weight: 7
---

The sources in `docs/` are Hugo-flavoured Markdown (front matter,
directory-style links such as `../building/`). The site you are reading is built
with mdBook from a **staged copy**: `book/default.nix` strips the front matter,
rewrites the links to `.md` files, adds the generated options reference and runs
`mdbook build`. The sources are never modified.

```
nix run .#docs-serve                           # live preview, http://127.0.0.1:3000
nix build .#docs -o result-docs && xdg-open result-docs/index.html
nix build .#checks.x86_64-linux.docs-lint --no-link
```

`docs-serve` stages `docs/` from the working tree (untracked files included, so
no `git add` needed), serves it with mdBook and re-stages on every save in
`docs/` or `book/`; the browser reloads itself. Set `DOCS_PORT` to change the
port; extra arguments go to `mdbook serve` (`nix run .#docs-serve -- --open`).
The generated options page is taken from the flake at launch, so restart to see
changes to `modules/`. The `nix build` commands, unlike `docs-serve`, only see
tracked files: `git add -N` new files first.

## What lives where

| Path                    | Role                                                              |
| ----------------------- | ----------------------------------------------------------------- |
| `book/SUMMARY.md`       | Chapter order of the site                                         |
| `book/book.toml`        | mdBook configuration                                              |
| `book/stage.sh`         | Stages `docs/` for mdBook (front matter, link rewriting)          |
| `book/default.nix`      | Options reference, site build, lint, the `docs-serve` app         |
| `book/serve.sh`         | The live-preview loop behind `docs-serve`                         |
| `book/lint.sh`          | The checks behind `docs-lint`                                     |
| `docs/design/`          | Design documents; section numbers are global                      |
| `docs/design/tier0/`    | One topic in its folder: design, CLI, runbook, audit guide        |
| `docs/development/`     | This developer guide (no numbered headings; see below)            |

## Adding or changing a page

1. Write Markdown under `docs/` with the front matter the neighbouring pages
   use. Link to siblings Hugo-style (`../name/`).
2. Add the page to `book/SUMMARY.md`.
3. Run `docs-lint`.

Do not number headings in `docs/development/`: numbered headings in
`docs/design/` and `docs/index.md` are the global design section numbers that
code comments cite.

## The lint

`docs-lint` fails when:

- a `design N.N` reference in `modules/`, `hosts/`, `tests/`, `pkgs/`,
  `flake.nix`, `CONTRIBUTING.md` or `docs/development/` has no matching numbered
  heading in `docs/design/` or `docs/index.md`;
- a relative link in the staged site points to a missing file.

External URLs are not checked.

## Options reference

`options.md` is generated with `nixosOptionsDoc` from a full NixOS evaluation of
`nixosModules.default`, filtered to `trust.*`. It cannot drift from the modules.
