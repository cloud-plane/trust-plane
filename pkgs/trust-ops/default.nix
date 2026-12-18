# SPDX-License-Identifier: Apache-2.0
#
# Operator tooling workspace (design 12): the online `trust-ops` binary and the
# offline `trust-ops-tier0` binary over the frontend-agnostic core. `crate`
# selects which binary a package ships, so the ceremony ISO can carry the
# offline one without the online client code (design 12.1). `cargo test` runs
# in the check phase: the online package tests the core and its own crates, the
# offline one its own crate.
{
  lib,
  rustPlatform,
  cmake,
  crate ? "trust-ops",
}:
let
  offline = crate == "trust-ops-tier0";
in
rustPlatform.buildRustPackage {
  pname = crate;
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

  cargoBuildFlags = [
    "--package"
    crate
  ];
  cargoTestFlags =
    if offline then
      [
        "--package"
        crate
      ]
    else
      [
        "--workspace"
        "--exclude"
        "trust-ops-tier0"
      ];

  # rustls' aws-lc-rs provider (TLS 1.3 with post-quantum hybrid key exchange).
  nativeBuildInputs = [ cmake ];
  dontUseCmakeConfigure = true;
  # nixpkgs defaults aws-lc-sys to a system AWS-LC that is not provided here;
  # build the vendored source instead.
  preBuild = "unset AWS_LC_SYS_USE_SYSTEM";
  preCheck = "unset AWS_LC_SYS_USE_SYSTEM";

  doCheck = true;

  meta = {
    description =
      if offline then
        "trust-plane offline Tier 0 tooling: roster validation and host check (design 12)"
      else
        "trust-plane operator tooling: roster validation and audit verification (design 12)";
    license = lib.licenses.asl20;
    mainProgram = crate;
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
}
