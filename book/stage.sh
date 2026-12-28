#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Stage the Hugo-flavoured docs/ tree as an mdBook source tree.
# Usage: stage.sh <repo-root> <out-dir> <options-page.md>
#
# Shared by the Nix build (book/default.nix) and `nix run .#docs-serve`.
# Needs: bash, awk, sed, find, xargs, coreutils.
set -euo pipefail

repo=$1
out=$2
options_page=$3
src=$out/src

rm -rf "$out"
mkdir -p "$src/design/tier0" "$src/design/tier1" "$src/development/lab"
cp "$repo/book/book.toml" "$out/book.toml"
cp "$repo/book/SUMMARY.md" "$src/SUMMARY.md"

strip() { # drop a leading YAML front-matter block
  awk 'NR==1 && $0=="---" {fm=1; next} fm && $0=="---" {fm=0; next} !fm' "$1"
}

for f in "$repo"/docs/index.md "$repo"/docs/ROADMAP.md \
  "$repo"/docs/design/*.md "$repo"/docs/design/*/*.md "$repo"/docs/development/*.md \
  "$repo"/docs/development/lab/*.md; do
  rel=${f#"$repo"/docs/}
  strip "$f" >"$src/$rel"
done

# Hugo directory links -> mdBook file links.
find "$src" -name '*.md' -print0 | xargs -0 sed -i -E \
  -e 's#\]\(\.\./([A-Za-z0-9_-]+)/(\#[^)]*)?\)#](\1.md\2)#g' \
  -e 's#\]\(\.\./(\#[^)]*)?\)#](../index.md\1)#g' \
  -e 's#\]\(design/([A-Za-z0-9_-]+)/(\#[^)]*)?\)#](design/\1.md\2)#g'

cp "$options_page" "$src/options.md"
chmod -R u+w "$out"
