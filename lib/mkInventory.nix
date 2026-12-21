# SPDX-License-Identifier: Apache-2.0
#
# Tier 1 roster (inventory manifest, design 12.5) derived from the fleet.
#
# The roster is the document `trust-ops` reads. Most of what it says about nodes
# is already declared for the fleet itself, so it is taken from there instead of
# being written a second time:
#
#  - the nodes, their addresses and the listener URLs come from the evaluated
#    NixOS configurations (`trust.spireDb.nodes`, `trust.openbaoRoot.apiPort`,
#    `trust.openbaoRoot.operatorListener`): `operator_url` is present exactly on
#    the nodes whose operator listener is enabled;
#  - an operator's `ssh_pub` comes from `trust.adminAccess.users.<name>.sshKeys`
#    when that account exists, and an explicit `sshPub` must be one of its keys.
#
# What only the roster knows (OpenPGP key, fingerprint, card serial, pinned
# certificate, the unseal threshold) is an argument. Public data only.
#
# The roster is checked into the site repository (`roster.json` of the site
# directory), so a change of it is a reviewed, signed commit that the operators
# pin by hash. The derived file and the committed one must not drift:
#
#  - `write` is the command that renders the roster into the site directory;
#  - `check` fails the build when `committed` (the checked-in file, a path in the
#    flake) differs from the derived roster, and shows the difference.
#
# Returns `{ manifest, file, write, check }`: the roster as an attrset (what
# `mkOperatorTrust` takes as `manifest`, with no import from derivation), as a
# JSON file with sorted keys, the writer program and the drift check (null
# without `committed`).
{ lib }:
{
  pkgs,
  # The result of `lib.mkFleet`: `{ names, nixosConfigurations, ... }`.
  fleet,
  rootOfTrust,
  site,
  env,
  # OpenBao unseal threshold: how many custodians' shares unseal a node.
  threshold,
  # Attrset: operator name -> {
  #   role,                      # "custodian" (holds a share) or e.g. "admin"
  #   fingerprint,               # OpenPGP fingerprint, 40 or 64 hex
  #   publicKey,                 # armored OpenPGP public key: the text or a path
  #   cardSerial,
  #   operatorCertSha256 ? null, # pin of the operator's PIV certificate
  #   sshPub ? null,             # default: the account's key in adminAccess
  # }
  operators,
  # PEM of the CA the clients pin for the API listener: the text or a path.
  apiCa ? null,
  health ? null,
  # The checked-in roster (a path), for the drift check.
  committed ? null,
  # How a node is addressed in its URLs: (name: ip: host). The address by default;
  # use the name when the node certificates carry names.
  urlHost ? (_name: ip: ip),
}:
let
  readText =
    v: if builtins.isPath v || !(lib.hasPrefix "-----BEGIN" v) then builtins.readFile v else v;

  configOf = name: fleet.nixosConfigurations.${name}.config;
  # The accounts are site-wide (extraModules), so any node's view will do.
  accounts = (configOf (lib.head fleet.names)).trust.adminAccess.users;

  operatorOf =
    name: o:
    let
      keys = accounts.${name}.sshKeys or [ ];
      sshPub =
        if (o.sshPub or null) == null then
          lib.head (keys ++ [ null ])
        else
          assert lib.assertMsg (
            keys == [ ] || lib.elem o.sshPub keys
          ) "mkInventory: operator ${name}: sshPub is not one of the keys of trust.adminAccess.users.${name}";
          o.sshPub;
    in
    lib.filterAttrs (_: v: v != null) {
      inherit name;
      inherit (o) role fingerprint;
      public_key_armor = readText o.publicKey;
      card_serial = o.cardSerial;
      operator_cert_sha256 = o.operatorCertSha256 or null;
      ssh_pub = sshPub;
    };

  nodeOf =
    name:
    let
      cfg = configOf name;
      ip = cfg.trust.spireDb.nodes.${name}.ip;
      host = urlHost name ip;
      listener = cfg.trust.openbaoRoot.operatorListener;
    in
    {
      inherit name ip;
      api_url = "https://${host}:${toString cfg.trust.openbaoRoot.apiPort}";
    }
    // lib.optionalAttrs listener.enable {
      operator_url = "https://${host}:${toString listener.port}";
    };

  manifest = lib.filterAttrs (_: v: v != null) {
    root_of_trust = rootOfTrust;
    inherit site env threshold;
    operators = lib.mapAttrsToList operatorOf operators;
    nodes = map nodeOf fleet.names;
    api_ca_pem = if apiCa == null then null else readText apiCa;
    targets = if health == null then null else { inherit health; };
  };
  # Sorted keys and indentation: stable, and a change reads as a diff.
  file =
    pkgs.runCommand "${site}-${env}-roster.json"
      {
        nativeBuildInputs = [ pkgs.jq ];
        json = builtins.toJSON manifest;
        passAsFile = [ "json" ];
      }
      ''
        jq -S . "$jsonPath" > "$out"
      '';

  write = pkgs.writeShellApplication {
    name = "write-roster";
    runtimeInputs = [ pkgs.coreutils ];
    text = ''
      dir=''${1:?usage: write-roster SITE-DIR}
      mkdir -p "$dir"
      install -m 0644 ${file} "$dir/roster.json"
      echo "wrote $dir/roster.json"
      echo "pin (--roster-sha256): $(sha256sum "$dir/roster.json" | cut -d' ' -f1)"
    '';
  };

  check =
    if committed == null then
      null
    else
      pkgs.runCommand "${site}-${env}-roster-check" { nativeBuildInputs = [ pkgs.diffutils ]; } ''
        if ! diff -u ${committed} ${file}; then
          echo >&2
          echo "the checked-in roster differs from the one derived from the fleet:" >&2
          echo "run the write-roster program of this inventory and commit the result" >&2
          exit 1
        fi
        touch "$out"
      '';
in
{
  inherit
    manifest
    file
    write
    check
    ;
}
