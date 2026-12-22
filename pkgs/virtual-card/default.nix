# SPDX-License-Identifier: Apache-2.0
#
# Test-only: Nitrokey's OpenPGP and PIV applets on one virtual card behind
# `vpcd`, and probes that read it with `trust-ops-card`. Not part of any host or
# release.
{
  lib,
  rustPlatform,
  cmake,
  pkg-config,
  pcsclite,
}:
rustPlatform.buildRustPackage {
  pname = "virtual-card";
  version = "0.1.0";

  # the probe uses the card crate of the trust-ops workspace
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      (lib.fileset.difference ./. (lib.fileset.maybeMissing ./target))
      (lib.fileset.difference ../trust-ops (lib.fileset.maybeMissing ../trust-ops/target))
    ];
  };
  sourceRoot = "source/virtual-card";

  cargoLock.lockFile = ./Cargo.lock;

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
    description = "Virtual OpenPGP and PIV card (behind vpcd) for trust-plane tests";
    license = lib.licenses.asl20;
    platforms = lib.platforms.linux;
  };
}
