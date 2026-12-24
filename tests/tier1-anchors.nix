# SPDX-License-Identifier: Apache-2.0
#
# Which CA each verifier of the Tier 1 profile trusts (design 13.5), and what
# `lib.mkBaoConfig` derives to issue from them. Evaluation only; the certificates
# are exercised by `spire-db` and `trust-ops-e2e`.
{
  self,
  lib,
  pkgs,
  ...
}:
let
  names = [
    "n1"
    "n2"
    "n3"
  ];
  fleetWith =
    extra:
    self.lib.mkFleet {
      nodes = lib.listToAttrs (
        lib.imap1 (i: name: lib.nameValuePair name { address = "10.0.0.${toString i}"; }) names
      );
      extraModules = [ { system.stateVersion = "25.11"; } ] ++ extra;
    };
  fleet = fleetWith [ ];
  # a site pins the public certificates by naming them
  pinned = fleetWith [
    {
      trust.spireDb.tls.caFile = ./fixtures/operator-trust/alice.pem;
      trust.spireDb.etcdTls.caFile = ./fixtures/operator-trust/bob.pem;
    }
  ];
  of = f: f.nixosConfigurations.n1.config;
  c = of fleet;
  inherit (c.trust) spireDb nodeCerts;
  root = c.trust.openbaoRoot.tls.caFile;

  bao = self.lib.mkBaoConfig {
    inherit pkgs fleet;
    transportCa = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----";
  };
  roles = lib.filter (lib.hasInfix "/roles/") (lib.attrNames bao.config.objects);

  expect = {
    "etcd's certificate is issued by pki-etcd" = nodeCerts.certs.etcd.mount == "pki-etcd";
    "PostgreSQL's by pki-db" = nodeCerts.certs.db.mount == "pki-db";
    "SPIRE's database client's by pki-db" = nodeCerts.certs.spire-db-client.mount == "pki-db";
    "etcd uses its own certificate" = spireDb.etcdTls.certFile == nodeCerts.certs.etcd.certFile;
    "etcd and PostgreSQL trust different CAs" = spireDb.etcdTls.caFile != spireDb.tls.caFile;
    "neither trusts the offline root" = spireDb.tls.caFile != root && spireDb.etcdTls.caFile != root;
    "SPIRE verifies the database with pki-db" =
      c.trust.spire.server.database.sslRootCert == spireDb.tls.caFile;
    "the PKI mounts" =
      lib.attrNames bao.config.mounts == [
        "pki-db"
        "pki-etcd"
        "pki-spire"
      ];
    "each node signs from both datastore CAs" =
      bao.config.policies.node-n1
      == lib.concatMapStrings (p: "path \"${p}\" { capabilities = [\"update\"] }\n") [
        "pki-etcd/sign/node-n1"
        "pki-db/sign/node-n1"
        "pki-db/sign/spire-db-client"
      ];
    "the signing roles" =
      roles == [
        "pki-db/roles/node-n1"
        "pki-db/roles/node-n2"
        "pki-db/roles/node-n3"
        "pki-db/roles/spire-db-client"
        "pki-etcd/roles/node-n1"
        "pki-etcd/roles/node-n2"
        "pki-etcd/roles/node-n3"
      ];
  };
  failed = lib.attrNames (lib.filterAttrs (_: ok: !ok) expect);
in
pkgs.runCommand "trust-tier1-anchors"
  {
    failed = lib.concatStringsSep "\n" failed;
    # the hook's scripts must carry a pinned certificate to the node
    reload = (of pinned).trust.spireDb.reloadTls;
    closure = pkgs.closureInfo { rootPaths = [ (of pinned).trust.spireDb.reloadTls ]; };
    etcdCa = "${./fixtures/operator-trust/bob.pem}";
    dbCa = "${./fixtures/operator-trust/alice.pem}";
  }
  ''
    if [ -n "$failed" ]; then
      printf 'FAIL: not true:\n%s\n' "$failed"
      exit 1
    fi
    grep -qxF "$etcdCa" "$closure/store-paths" || { echo "FAIL: etcd's CA is not in the closure"; exit 1; }
    grep -qxF "$dbCa" "$closure/store-paths" || { echo "FAIL: PostgreSQL's CA is not in the closure"; exit 1; }
    touch "$out"
  ''
