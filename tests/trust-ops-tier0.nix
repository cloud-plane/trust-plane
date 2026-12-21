# SPDX-License-Identifier: Apache-2.0
#
# Packaging check of the offline `trust-ops-tier0` binary (design 12.1),
# host-side -- no VM, no KVM.
#
# The offline tool must link no HTTP, TLS or SSH client: the tier boundary is
# files only. This reads `Cargo.lock`, walks the dependency closure of the
# `trust-ops-tier0` crate and fails if it reaches the online crate or a
# network client crate. Crypto primitive crates (`aws-lc-rs`) are deliberately
# not listed: they open no connections, and the CA key path prefers the most
# scrutinised implementation over a pure-Rust one. `pcsc` is not listed either:
# it talks to the local `pcscd` socket for the cards (design 12.7), not to a
# network. The behaviour of the binary (pinned validation, the
# audit header, the refusals, degraded mode) is covered by its functional
# tests in `crates/tier0/tests`, which run in the package build.
{ pkgs, ... }:
let
  lock = ../pkgs/trust-ops/Cargo.lock;

  closure = pkgs.writeText "offline-closure.py" ''
    import sys, tomllib

    with open(sys.argv[1], "rb") as f:
        pkgs = {p["name"]: p.get("dependencies", []) for p in tomllib.load(f)["package"]}
    seen, todo = set(), ["trust-ops-tier0"]
    while todo:
        n = todo.pop()
        if n in seen:
            continue
        seen.add(n)
        # entries may carry a version suffix: "name 1.2.3 (registry...)"
        todo += [d.split(" ")[0] for d in pkgs.get(n, [])]
    banned = {
        "trust-ops-bao", "rustls", "hyper", "reqwest", "openssl", "openssl-sys",
        "native-tls", "ureq", "ssh2", "russh", "tokio", "mio", "socket2",
    }
    if "trust-ops-tier0" not in pkgs:
        print("trust-ops-tier0 is not in Cargo.lock")
        sys.exit(1)
    bad = sorted(seen & banned)
    if bad:
        print("network crates in the offline closure:", ", ".join(bad))
        sys.exit(1)
    print(f"offline closure ok: {len(seen)} crates, none of the banned network crates")
  '';
in
pkgs.runCommand "trust-ops-tier0-offline" { nativeBuildInputs = [ pkgs.python3 ]; } ''
  mkdir -p "$out"
  python3 -I ${closure} ${lock} | tee "$out/SUMMARY"
''
