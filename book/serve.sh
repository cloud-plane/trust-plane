#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Live preview of the documentation: `nix run .#docs-serve [-- mdbook flags]`.
# Stages docs/ from the working tree (untracked files included), serves it with
# mdBook and re-stages when docs/ or book/ change. The generated options page
# comes from the flake as evaluated at launch; restart to pick up changes to
# modules/.
#
# Environment: DOCS_PORT (default 3000); TRUST_OPTIONS_PAGE and STAGE_SH are set
# by the Nix wrapper.
set -euo pipefail

repo=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
[ -d "$repo/docs" ] && [ -d "$repo/book" ] || {
  echo "run from inside the trust-plane checkout" >&2
  exit 1
}

work=$(mktemp -d)
pids=()
cleanup() {
  for p in "${pids[@]}"; do
    # Freeze first so the watcher cannot spawn a new child while we collect
    # the current ones, then kill it and its children.
    kill -STOP "$p" 2>/dev/null || continue
    kids=$(pgrep -P "$p" || true)
    kill -KILL "$p" 2>/dev/null || true
    # shellcheck disable=SC2086 # word splitting of the pid list is intended
    [ -z "$kids" ] || kill -KILL $kids 2>/dev/null || true
  done
  rm -rf "$work"
}
trap cleanup EXIT
trap "exit 130" INT TERM

stage() {
  # Stage aside, then sync, so mdBook never sees a half-written tree.
  bash "$STAGE_SH" "$repo" "$work/new" "$TRUST_OPTIONS_PAGE"
  mkdir -p "$work/site"
  rsync -a --checksum --delete "$work/new/" "$work/site/"
}

stage

(
  while inotifywait -qq -r -e close_write,create,delete,move \
    "$repo/docs" "$repo/book"; do
    sleep 0.3 # debounce editor save bursts
    stage || echo "stage failed; fix the error and save again" >&2
  done
) &
pids+=($!)

# mdBook watches $work/site and rebuilds + reloads the browser itself.
# Run in the background and wait, so INT/TERM traps fire immediately.
mdbook serve "$work/site" --hostname 127.0.0.1 --port "${DOCS_PORT:-3000}" "$@" &
pids+=($!)
wait $!
