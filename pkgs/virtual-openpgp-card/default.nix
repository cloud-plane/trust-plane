# SPDX-License-Identifier: Apache-2.0
#
# Test-only: Nitrokey's OpenPGP applet as a virtual card behind `vpcd`, and a
# probe that reads it with `trust-ops-card`. Not part of any host or release.
{
  lib,
  rustPlatform,
  cmake,
  pkg-config,
  pcsclite,
}:
rustPlatform.buildRustPackage {
  pname = "virtual-openpgp-card";
  version = "0.1.0";

  # the probe uses the card crate of the trust-ops workspace
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      (lib.fileset.difference ./. (lib.fileset.maybeMissing ./target))
      (lib.fileset.difference ../trust-ops (lib.fileset.maybeMissing ../trust-ops/target))
    ];
  };
  sourceRoot = "source/virtual-openpgp-card";

  cargoLock = {
    lockFile = ./Cargo.lock;
    # opcard and dev-vpicc are git dependencies from one repository (dev-vpicc
    # is not published). A hash, not allowBuiltinFetchGit: that would fetch
    # from GitHub at evaluation, for every `nix flake check`.
    outputHashes = {
      "dev-vpicc-0.1.0" = "sha256-xngXkxJzYwxZgHy0miJkEslsK/zVWIbjn59oIC3mkTI=";
      "opcard-1.11.0" = "sha256-xngXkxJzYwxZgHy0miJkEslsK/zVWIbjn59oIC3mkTI=";
    };
  };

  # littlefs2-sys generates its bindings with libclang
  nativeBuildInputs = [
    cmake
    pkg-config
    rustPlatform.bindgenHook
  ];
  buildInputs = [ pcsclite ];
  dontUseCmakeConfigure = true;
  # as for trust-ops: build the AWS-LC that trust-ops-card vendors
  preBuild = "unset AWS_LC_SYS_USE_SYSTEM";
  preCheck = "unset AWS_LC_SYS_USE_SYSTEM";

  meta = {
    description = "Virtual OpenPGP card (opcard behind vpcd) for trust-plane tests";
    license = lib.licenses.asl20;
    platforms = lib.platforms.linux;
  };
}
