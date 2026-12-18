# SPDX-License-Identifier: Apache-2.0
#
# Operator tooling workspace (design 12): the online `trust-ops` binary over the
# frontend-agnostic core. `cargo test` runs in the check phase, so building the
# package proves the audit chain, roster rules and Shamir arithmetic.
{
  lib,
  rustPlatform,
  cmake,
}:
rustPlatform.buildRustPackage {
  pname = "trust-ops";
  version = "0.1.0";

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./Cargo.toml
      ./Cargo.lock
      ./crates
    ];
  };

  cargoLock.lockFile = ./Cargo.lock;

  # rustls' aws-lc-rs provider (TLS 1.3 with post-quantum hybrid key exchange).
  nativeBuildInputs = [ cmake ];
  dontUseCmakeConfigure = true;
  # nixpkgs defaults aws-lc-sys to a system AWS-LC that is not provided here;
  # build the vendored source instead.
  preBuild = "unset AWS_LC_SYS_USE_SYSTEM";
  preCheck = "unset AWS_LC_SYS_USE_SYSTEM";

  doCheck = true;

  meta = {
    description = "trust-plane operator tooling: roster validation and audit verification (design 12)";
    license = lib.licenses.asl20;
    mainProgram = "trust-ops";
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
}
