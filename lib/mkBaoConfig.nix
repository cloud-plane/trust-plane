# SPDX-License-Identifier: Apache-2.0
#
# The configuration of the root OpenBao (design 4.5 step 7, 7.5) as data: what
# `trust-ops bao verify` compares OpenBao with and `trust-ops bao apply` writes.
#
# The baseline is what the Tier 1 node services need, derived from the fleet:
# the three PKI mounts, certificate auth, one signing role, policy and login per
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
  # Who logs in with a certificate of their own, or null:
  #   {
  #     admins.<name> = { certificate; operator ? false; };  # read; Raft peers
  #     ci = <certificate>;         # writes the configuration: root in effect
  #     emergency = <certificate>;  # sealed break-glass: everything (design 7.4)
  #   }
  # Certificates are self-signed leaves, PEM text or path, each pinned as is.
  identities ? null,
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
  datastoreMounts = [
    "pki-etcd"
    "pki-db"
  ];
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

  policy =
    rules:
    lib.concatStrings (
      lib.mapAttrsToList (
        path: caps: "path \"${path}\" { capabilities = ${builtins.toJSON caps} }\n"
      ) rules
    );
  manage = [
    "create"
    "read"
    "update"
    "delete"
    "list"
  ];

  # What `bao apply`, `csr` and `import-signed` write. Whoever writes policies
  # can grant themselves anything: this login is root in effect.
  ciPolicy =
    verifyPolicy
    + policy (
      {
        "sys/mounts/*" = manage;
        "sys/auth/*" = manage ++ [ "sudo" ];
        "sys/policies/acl/*" = manage;
      }
      // lib.genAttrs [
        "sys/quotas/rate-limit/*"
        "identity/group/name/*"
        "auth/+/certs/*"
        "auth/+/role/*"
        "auth/token/roles/*"
        "+/roles/*"
        "+/keys/*"
        "+/config/*"
        "+/issuer/*"
        "+/key/*"
        "+/intermediate/*"
        "+/intermediate/generate/internal"
        "+/root/generate/internal"
      ] (_: manage)
    );

  identityPolicies = {
    bao-ci = ciPolicy;
    bao-operator = policy {
      "sys/storage/raft/configuration" = [ "read" ];
      "sys/storage/raft/autopilot/state" = [ "read" ];
      "sys/storage/raft/remove-peer" = [ "update" ];
    };
    bao-emergency = policy {
      "*" = manage ++ [
        "patch"
        "sudo"
      ];
    };
  };

  # name -> certificate, policies, token lifetime
  logins =
    let
      one = certificate: token_policies: ttl: max: {
        certificate = lib.trim (readText certificate);
        inherit token_policies;
        token_ttl = ttl;
        token_max_ttl = max;
      };
      admins = lib.mapAttrs (
        _: a:
        one a.certificate ([ "bao-verify" ] ++ lib.optional (a.operator or false) "bao-operator") 3600 (
          4 * 3600
        )
      ) (identities.admins or { });
      reserved = [
        "ci"
        "emergency"
        "spire-server"
      ]
      ++ map (n: "node-${n}") nodes;
      clash = lib.intersectLists reserved (lib.attrNames admins);
      all = admins // {
        ci = one identities.ci [ "bao-ci" ] tokenTtl tokenTtl;
        emergency = one identities.emergency [ "bao-emergency" ] 3600 3600;
      };
      certificates = lib.mapAttrsToList (_: l: l.certificate) all;
    in
    if identities == null then
      { }
    else
      assert lib.assertMsg (
        identities ? ci && identities ? emergency
      ) "mkBaoConfig: identities needs both ci and emergency";
      assert lib.assertMsg (clash == [ ]) "mkBaoConfig: admin names taken: ${toString clash}";
      assert lib.assertMsg (
        lib.unique certificates == certificates
      ) "mkBaoConfig: two identities share a certificate";
      all;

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
      # etcd and PostgreSQL trust a CA of their own each, self-signed
      # (design 13.5): `trust-ops bao generate-ca`.
      mounts = lib.genAttrs (datastoreMounts ++ [ "pki-spire" ]) (_: {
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
              "pki-etcd/sign/node-${node}"
              "pki-db/sign/node-${node}"
              "pki-db/sign/${spireDbRole}"
            ])
          ) nodes
        )
        // {
          spire-server = updateOn [ "pki-spire/root/sign-intermediate" ];
          bao-verify = verifyPolicy;
        }
        // lib.optionalAttrs (identities != null) identityPolicies;
      objects =
        lib.listToAttrs (
          lib.concatMap (
            node:
            map (mount: lib.nameValuePair "${mount}/roles/node-${node}" (role node)) datastoreMounts
            ++ [
              (lib.nameValuePair "auth/cert/certs/node-${node}" (
                login "node-${node}" [ node ] // { token_ttl = tokenTtl; }
              ))
            ]
          ) nodes
        )
        // {
          "pki-db/roles/${spireDbRole}" = role "spire-server";
          "auth/cert/certs/spire-server" = login "spire-server" nodes;
        }
        // lib.mapAttrs' (name: l: lib.nameValuePair "auth/cert/certs/${name}" l) logins;
      why = {
        "sys/mounts/pki-etcd" = "the only CA etcd and its clients trust";
        "sys/mounts/pki-db" = "the only CA PostgreSQL and its clients trust";
        "sys/mounts/pki-spire" = "signs the CA of each SPIRE server";
        "sys/auth/cert" = "lets a node log in with its transport certificate";
        "pki-db/roles/${spireDbRole}" = "the one name SPIRE presents to its database";
        "auth/cert/certs/spire-server" = "each SPIRE server gets its CA signed";
        "sys/policies/acl/bao-verify" = "reads everything verify compares, changes nothing";
      }
      // lib.listToAttrs (
        lib.concatMap (node: [
          (lib.nameValuePair "pki-etcd/roles/node-${node}" "${node} may ask for a certificate with its own name only")
          (lib.nameValuePair "pki-db/roles/node-${node}" "${node} may ask for a certificate with its own name only")
          (lib.nameValuePair "auth/cert/certs/node-${node}" "${node} renews its node certificates")
        ]) nodes
      )
      // lib.mapAttrs' (
        name: _: lib.nameValuePair "auth/cert/certs/${name}" "the certificate login of ${name}"
      ) logins;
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
        nativeBuildInputs = [
          pkgs.jq
          pkgs.openssl
        ];
        json = builtins.toJSON declaration;
        passAsFile = [ "json" ];
      }
      (
        # pinned as is: a CA certificate would let whatever it signs log in
        lib.concatStrings (
          lib.mapAttrsToList (name: l: ''
            if openssl x509 -noout -text -in ${pkgs.writeText "${name}.pem" l.certificate} | grep -q 'CA:TRUE'; then
              echo >&2 "identity ${name}: the certificate is a CA; give a leaf"
              exit 1
            fi
          '') logins
        )
        + ''
          jq -S . "$jsonPath" > "$out"
        ''
      );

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
