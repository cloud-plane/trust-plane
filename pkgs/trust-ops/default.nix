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
  pkg-config,
  pcsclite,
  gnupg,
  openssl,
  makeWrapper,
  crate ? "trust-ops",
  # Build the offline binary as the dev binary (`--features dev`): the
  # `--degraded` bypass, software cards and a threshold floor of 1. Only the
  # dev test run and the interop check do this; it is never a shipped package.
  dev ? false,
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
  ]
  ++ lib.optionals dev [
    "--features"
    "dev"
  ];
  cargoTestFlags =
    if offline then
      [
        "--package"
        crate
        # the card layer's framing tests run here too: the offline package is
        # the one that links it
        "--package"
        "trust-ops-card"
      ]
    else
      [
        "--workspace"
        "--exclude"
        "trust-ops-tier0"
        "--exclude"
        "trust-ops-card"
      ];

  # The online binary: rustls' aws-lc-rs provider (TLS 1.3 with post-quantum
  # hybrid key exchange). The offline one: AWS-LC for the CA key, and `gpg` for
  # wrapping shares (design 12.7), found on a pinned PATH.
  # Both binaries reach the cards over PC/SC (libpcsclite talks to the local
  # pcscd socket): the offline one for the share cards, the online one for the
  # operator's authentication key (design 12.9).
  nativeBuildInputs = [
    cmake
  ]
  ++ [ pkg-config ]
  ++ lib.optionals offline [ makeWrapper ];
  buildInputs = [ pcsclite ];
  nativeCheckInputs = lib.optionals offline [
    gnupg
    openssl
  ];
  postInstall = lib.optionalString offline ''
    wrapProgram $out/bin/trust-ops-tier0 --prefix PATH : ${lib.makeBinPath [ gnupg ]}
  '';
  # The functional tests of `ca` run over software cards and need the dev
  # binary, so they run in the dev build's check. The shipped build's check
  # runs the tests that need no dev option, including that the binary has none.
  checkFeatures = lib.optionals (offline && dev) [ "dev" ];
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
