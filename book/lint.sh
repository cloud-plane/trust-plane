#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Documentation lint. Usage: lint.sh <repo-root> <staged-book-src>
#  1. every "design N.N" reference (any case) in code, CI and docs resolves to a
#     numbered heading in docs/ (section numbers are global; comments cite them);
#  2. every relative link in the staged book resolves to a file (links inside
#     fenced code blocks are examples and are ignored; anchors are not checked).
set -euo pipefail

repo=$1
src=$2
fail=0

# Numbered headings: "## 3. Architecture", "### 3.1 Overview", ...
headings=$(grep -hE '^#{1,6} [0-9]+(\.[0-9]+)*\.? ' "$repo"/docs/index.md "$repo"/docs/design/*.md "$repo"/docs/design/*/*.md |
  sed -E 's/^#+ ([0-9]+(\.[0-9]+)*)\.? .*/\1/' | sort -u)

while IFS=: read -r file line ref; do
  num=${ref#* }
  if ! grep -qxF "$num" <<<"$headings"; then
    echo "${file#"$repo"/}:$line: '$ref' has no matching heading in docs/"
    fail=1
  fi
done < <(cd "$repo" && grep -rnoiE 'design [0-9]+(\.[0-9]+)*' \
  modules hosts tests pkgs flake.nix .github README.md CONTRIBUTING.md docs 2>/dev/null |
  sed -E "s#^#$repo/#")

while IFS= read -r md; do
  dir=$(dirname "$md")
  while IFS= read -r link; do
    target=${link%%#*}
    [ -z "$target" ] && continue
    case $target in http://* | https://* | mailto:*) continue ;; esac
    if [ ! -e "$dir/$target" ]; then
      echo "${md#"$src"/}: broken link '$link'"
      fail=1
    fi
  done < <(awk '/^```/ {fence = !fence; next} !fence' "$md" | grep -oE '\]\([^)]+\)' | sed -E 's/^\]\((.*)\)$/\1/')
done < <(find "$src" -name '*.md')

exit $fail
