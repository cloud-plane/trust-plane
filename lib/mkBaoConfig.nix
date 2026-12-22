# SPDX-License-Identifier: Apache-2.0
#
# The configuration of the root OpenBao (design 4.5 step 7, 7.5) as data: what
# `trust-ops bao verify` compares OpenBao with and `trust-ops bao apply` writes.
#
# The baseline is what the Tier 1 node services need, derived from the fleet:
# the two PKI mounts, certificate auth, one signing role, policy and login per
# node, SPIRE's, the audit devices of the OpenBao configuration and a read-only
# policy for the verifying identity. The site adds to it with `modules`.
#
# The comparison is a closed world: what is not in this file and is found in
# OpenBao is a finding. So the file is the whole truth, and like the roster it
# is checked into the site repository, where a change of it is a reviewed,
# signed commit:
#
#  - `write` is the command that renders it into the site directory;
#  - `check` fails the build when `committed` differs from the derived file.
#
# It holds public data only: it is in the world-readable Nix store.
#
# Returns `{ config, file, write, check }`.
{ lib }:
{
  pkgs,
  # The result of `lib.mkFleet`: `{ names, nixosConfigurations, ... }`.
  fleet,
  # PEM of the transport CA the certificate logins are pinned to: text or path.
  transportCa,
  # Mount name -> the certificate chain its intermediate was imported with (text
  # or path, `issued/<ticket id>/chain.pem`). `verify` accepts no other.
  issuers ? { },
  # Modules that add to or override the baseline: `mounts`, `auth`, `audit`,
  # `policies`, `objects` and `why`.
  modules ? [ ],
  # The checked-in file (a path), for the drift check.
  committed ? null,
}:
let
  readText =
    v: if builtins.isPath v || !(lib.hasPrefix "-----BEGIN" v) then builtins.readFile v else v;
  ca = lib.trim (readText transportCa);

  day = 24 * 3600;
  leafTtl = 7 * day;
  tokenTtl = 15 * 60;
  spireDbRole = "spire-db-client";
  nodes = fleet.names;

  # A role that issues one name and nothing else.
  role = commonName: {
    allowed_domains = [ commonName ];
    allow_bare_domains = true;
    allow_subdomains = false;
    allow_glob_domains = false;
    allow_any_name = false;
    allow_localhost = false;
    allow_ip_sans = false;
    key_type = "ec";
    key_bits = 256;
    ttl = leafTtl;
    max_ttl = leafTtl;
  };
  updateOn = paths: lib.concatMapStrings (p: "path \"${p}\" { capabilities = [\"update\"] }\n") paths;

  # What `verify` reads, for a token that can change nothing.
  verifyPolicy =
    let
      allow = caps: path: "path \"${path}\" { capabilities = ${builtins.toJSON caps} }\n";
      read = allow [
        "read"
        "list"
      ];
    in
    lib.concatMapStrings read [
      "sys/mounts"
      "sys/auth"
      "sys/policies/acl"
      "sys/policies/acl/*"
      "sys/quotas/rate-limit"
      "sys/quotas/rate-limit/*"
      "sys/namespaces"
      "identity/group/id"
      "identity/group/id/*"
      "identity/group/name/*"
      "identity/entity/id"
      "identity/entity/id/*"
      "auth/+/certs"
      "auth/+/certs/*"
      "auth/+/crls"
      "auth/+/role"
      "auth/+/role/*"
      "auth/+/roles"
      "auth/+/roles/*"
      "auth/+/config"
      "+/roles"
      "+/roles/*"
      "+/config/*"
      "+/issuers"
      "+/issuer/*"
      "+/keys"
      "+/keys/*"
    ]
    # the audit table is a sudo path
    + allow [
      "read"
      "sudo"
    ] "sys/audit";

  baseline =
    let
      devices = fleet.nixosConfigurations.${lib.head nodes}.config.trust.openbaoRoot.auditDevices;
      login = name: names: {
        certificate = ca;
        allowed_common_names = names;
        token_policies = [ name ];
      };
    in
    {
      mounts = lib.genAttrs [ "pki-infra" "pki-spire" ] (_: {
        type = "pki";
        max_lease_ttl = 365 * day;
      });
      auth.cert.type = "cert";
      audit = lib.listToAttrs (
        map (
          d:
          lib.nameValuePair d.name {
            type = "file";
            file_path = d.filePath;
          }
        ) devices
      );
      policies =
        lib.listToAttrs (
          map (
            node:
            lib.nameValuePair "node-${node}" (updateOn [
              "pki-infra/sign/node-${node}"
              "pki-infra/sign/${spireDbRole}"
            ])
          ) nodes
        )
        // {
          spire-server = updateOn [ "pki-spire/root/sign-intermediate" ];
          bao-verify = verifyPolicy;
        };
      objects =
        lib.listToAttrs (
          lib.concatMap (node: [
            (lib.nameValuePair "pki-infra/roles/node-${node}" (role node))
            (lib.nameValuePair "auth/cert/certs/node-${node}" (
              login "node-${node}" [ node ] // { token_ttl = tokenTtl; }
            ))
          ]) nodes
        )
        // {
          "pki-infra/roles/${spireDbRole}" = role "spire-server";
          "auth/cert/certs/spire-server" = login "spire-server" nodes;
        };
      why = {
        "sys/mounts/pki-infra" = "issues the certificates of PostgreSQL, etcd and SPIRE's database client";
        "sys/mounts/pki-spire" = "signs the CA of each SPIRE server";
        "sys/auth/cert" = "lets a node log in with its transport certificate";
        "pki-infra/roles/${spireDbRole}" = "the one name SPIRE presents to its database";
        "auth/cert/certs/spire-server" = "each SPIRE server gets its CA signed";
        "sys/policies/acl/bao-verify" = "reads everything verify compares, changes nothing";
      }
      // lib.listToAttrs (
        lib.concatMap (node: [
          (lib.nameValuePair "pki-infra/roles/node-${node}" "${node} may ask for a certificate with its own name only")
          (lib.nameValuePair "auth/cert/certs/node-${node}" "${node} renews its node certificates")
        ]) nodes
      );
    };

  inherit
    (
      (lib.evalModules {
        modules = [
          {
            options =
              let
                json = (pkgs.formats.json { }).type;
                of =
                  type: description:
                  lib.mkOption {
                    type = lib.types.attrsOf type;
                    default = { };
                    inherit description;
                  };
              in
              {
                mounts = of (lib.types.attrsOf json) "Secrets engines by path: `type` and settings.";
                auth = of (lib.types.attrsOf json) "Auth methods by path: `type` and settings.";
                audit = of (lib.types.attrsOf json) "Audit devices by path (verified only).";
                policies = of lib.types.lines "ACL policies by name: the policy text.";
                objects = of (lib.types.attrsOf json) "Roles, logins, groups, quotas, keys by API path.";
                why = of lib.types.str "What needs an entry, by its id in `verify`'s output.";
              };
          }
          { config = baseline; }
        ]
        ++ modules;
      })
    )
    config
    ;

  declaration = config // {
    version = 1;
    issuers = lib.mapAttrs (_: readText) issuers;
  };

  # Sorted keys and indentation: stable, and a change reads as a diff.
  file =
    pkgs.runCommand "bao-config.json"
      {
        nativeBuildInputs = [ pkgs.jq ];
        json = builtins.toJSON declaration;
        passAsFile = [ "json" ];
      }
      ''
        jq -S . "$jsonPath" > "$out"
      '';

  write = pkgs.writeShellApplication {
    name = "write-bao-config";
    runtimeInputs = [ pkgs.coreutils ];
    text = ''
      dir=''${1:?usage: write-bao-config SITE-DIR}
      mkdir -p "$dir"
      install -m 0644 ${file} "$dir/bao.json"
      echo "wrote $dir/bao.json"
    '';
  };

  check =
    if committed == null then
      null
    else
      pkgs.runCommand "bao-config-check" { nativeBuildInputs = [ pkgs.diffutils ]; } ''
        if ! diff -u ${committed} ${file}; then
          echo >&2
          echo "the checked-in OpenBao configuration differs from the derived one:" >&2
          echo "run the write-bao-config program and commit the result" >&2
          exit 1
        fi
        touch "$out"
      '';
in
{
  config = declaration;
  inherit file write check;
}
