# SPDX-License-Identifier: Apache-2.0
#
# The test-only `spiffe` crate client and server (tests/spiffe-probe).
{ pkgs }:
pkgs.rustPlatform.buildRustPackage {
  pname = "spiffe-probe";
  version = "0.0.0";
  src = pkgs.lib.fileset.toSource {
    root = ../spiffe-probe;
    fileset = pkgs.lib.fileset.unions [
      ../spiffe-probe/Cargo.toml
      ../spiffe-probe/Cargo.lock
      ../spiffe-probe/src
    ];
  };
  cargoLock.lockFile = ../spiffe-probe/Cargo.lock;
  meta.mainProgram = "spiffe-probe";
}
