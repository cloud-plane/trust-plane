# SPDX-License-Identifier: Apache-2.0
#
# Packaging check of the offline `trust-ops-tier0` binary (design 12.1),
# host-side -- no VM, no KVM.
#
# The offline tool must link no HTTP, TLS or SSH client: the tier boundary is
# files only. This reads `Cargo.lock`, walks the dependency closure of the
# `trust-ops-tier0` crate and fails unless it is exactly the reviewed list in
# `trust-ops-tier0.crates`: a list of what is allowed, so that a network client
# nobody thought to name cannot slip in, and so that every new crate next to a
# CA key is read before it lands. `pcsc` is on it: it talks to the local
# `pcscd` socket for the cards (design 12.7), not to a network. The behaviour
# of the binary (pinned validation, the audit header, the refusals, degraded
# mode) is covered by its functional tests in `crates/tier0/tests`, which run
# in the package build.
{ pkgs, ... }:
let
  lock = ../pkgs/trust-ops/Cargo.lock;
  allowed = ./trust-ops-tier0.crates;

  closure = pkgs.writeText "offline-closure.py" ''
    import sys, tomllib

    with open(sys.argv[1], "rb") as f:
        pkgs = {}
        # a crate locked at two versions depends on what either does
        for p in tomllib.load(f)["package"]:
            pkgs.setdefault(p["name"], []).extend(p.get("dependencies", []))
    seen, todo = set(), ["trust-ops-tier0"]
    while todo:
        n = todo.pop()
        if n in seen:
            continue
        seen.add(n)
        # entries may carry a version suffix: "name 1.2.3 (registry...)"
        todo += [d.split(" ")[0] for d in pkgs.get(n, [])]
    if "trust-ops-tier0" not in pkgs:
        print("trust-ops-tier0 is not in Cargo.lock")
        sys.exit(1)
    with open(sys.argv[2]) as f:
        allowed = {l.strip() for l in f if l.strip() and not l.startswith("#")}
    extra, gone = sorted(seen - allowed), sorted(allowed - seen)
    if extra:
        print("crates in the offline closure that are not allowed:", ", ".join(extra))
    if gone:
        print("allowed crates no longer in the closure (drop them):", ", ".join(gone))
    if extra or gone:
        sys.exit(1)
    print(f"offline closure ok: exactly the {len(seen)} allowed crates")
  '';
in
pkgs.runCommand "trust-ops-tier0-offline" { nativeBuildInputs = [ pkgs.python3 ]; } ''
  mkdir -p "$out"
  python3 -I ${closure} ${lock} ${allowed} | tee "$out/SUMMARY"
''
