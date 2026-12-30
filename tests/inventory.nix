# SPDX-License-Identifier: Apache-2.0
#
# `lib.mkInventory` (design 12.5): the Tier 1 roster derived from the fleet.
# Evaluation plus one run of the real validator. Checked:
#
#  - nodes, addresses and listener URLs are the fleet's own: `operator_url` is
#    present exactly when the node's operator listener is enabled;
#  - `ssh_pub` comes from `trust.adminAccess.users`, an explicit `sshPub` that is
#    not one of that account's keys fails at evaluation;
#  - optional fields are left out, not null;
#  - `trust-ops roster validate` accepts the file;
#  - `mkOperatorTrust` takes the attrset as its manifest, so one description
#    feeds both the roster and the listener's pool;
#  - `urlHost` changes the host of the URLs;
#  - `write` renders `roster.json` into a site directory and prints the pin, and
#    `check` passes for the committed roster and fails, showing the diff, for a
#    stale one.
{
  self,
  lib,
  pkgs,
  ...
}:
let
  fx = ./fixtures/operator-trust;
  alicePin = "cbc1c9583eb7e77d6fb929c337209893898a41c5c1ddb46972b3bf869ad2b154";
  armor = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----";
  aliceKey = "sk-ssh-ed25519@openssh.com AAAA-alice alice";

  mkFleet =
    extra:
    self.lib.mkFleet (
      {
        nodes = {
          n1 = {
            address = "10.0.0.1";
            modules = [ { system.stateVersion = "25.11"; } ];
          };
          n2 = {
            address = "10.0.0.2";
            modules = [ { system.stateVersion = "25.11"; } ];
          };
        };
        extraModules = [
          {
            trust.adminAccess.users.alice = {
              role = "admin";
              sshKeys = [ aliceKey ];
            };
          }
        ];
      }
      // extra
    );

  pool = self.lib.mkOperatorTrust {
    inherit pkgs;
    manifest = {
      operators = [
        {
          name = "x";
          operator_cert_sha256 = alicePin;
        }
      ];
    };
    certs.x = fx + "/alice.pem";
  };
  fleetOn = mkFleet { operatorTrustFile = pool; };
  fleetOff = mkFleet { };

  operators = {
    alice = {
      role = "custodian";
      fingerprint = "0123456789ABCDEF0123456789ABCDEF01234567";
      publicKey = armor;
      cardSerial = "T1-1";
      operatorCertSha256 = alicePin;
    };
    bob = {
      role = "custodian";
      fingerprint = "0123456789ABCDEF0123456789ABCDEF01234568";
      publicKey = ./fixtures/inventory/bob.asc;
      cardSerial = "T1-2";
    };
  };
  inv =
    fleet: extra:
    self.lib.mkInventory (
      {
        inherit pkgs fleet operators;
        rootOfTrust = "example";
        site = "dus";
        env = "dev";
        threshold = 2;
      }
      // extra
    );

  caPem = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----";
  on = inv fleetOn { apiCa = caPem; };
  off = inv fleetOff { };
  named = inv fleetOn { urlHost = name: _ip: "${name}.example.test"; };
  badKey = inv fleetOff {
    operators = operators // {
      alice = operators.alice // {
        sshPub = "ssh-ed25519 AAAA-other";
      };
    };
  };
  goodKey = inv fleetOff {
    operators = operators // {
      alice = operators.alice // {
        sshPub = aliceKey;
      };
    };
  };

  fresh = inv fleetOn {
    apiCa = caPem;
    committed = on.file;
  };
  stale = inv fleetOn { committed = pkgs.writeText "stale-roster.json" "{}"; };

  fails = expr: !(builtins.tryEval (builtins.deepSeq expr.manifest true)).success;
  nodeOf = i: n: lib.findFirst (x: x.name == n) null i.manifest.nodes;
  opOf = i: n: lib.findFirst (x: x.name == n) null i.manifest.operators;

  facts = builtins.toJSON {
    operatorUrlOn = (nodeOf on "n1").operator_url;
    apiUrlOn = (nodeOf on "n1").api_url;
    ipN2 = (nodeOf on "n2").ip;
    operatorUrlOff = (nodeOf off "n1") ? operator_url;
    apiUrlOff = (nodeOf off "n2").api_url;
    namedUrl = (nodeOf named "n2").operator_url;
    sshAlice = (opOf on "alice").ssh_pub;
    sshBob = (opOf on "bob") ? ssh_pub;
    pinBob = (opOf on "bob") ? operator_cert_sha256;
    keyFromFile = (opOf on "bob").public_key_armor == armor;
    noCa = off.manifest ? api_ca_pem;
    noTargets = off.manifest ? targets;
    explicitKeyOk = (opOf goodKey "alice").ssh_pub == aliceKey;
    badKeyFails = fails badKey;
    pool =
      (self.lib.mkOperatorTrust {
        inherit pkgs;
        manifest = on.manifest;
        certs.alice = fx + "/alice.pem";
      })
        ? outPath;
  };
in
pkgs.runCommand "trust-inventory"
  {
    inherit facts;
    onFile = on.file;
    writer = on.write;
    checkFresh = fresh.check;
    staleFails = pkgs.testers.testBuildFailure stale.check;
    offFile = off.file;
    nativeBuildInputs = [
      self.packages.${pkgs.stdenv.hostPlatform.system}.trust-ops
      pkgs.jq
    ];
  }
  ''
    mkdir -p "$out"
    q() { echo "$facts" | jq -r "$1"; }

    echo "== the nodes come from the fleet =="
    [ "$(q .operatorUrlOn)" = https://10.0.0.1:8210 ]
    [ "$(q .apiUrlOn)" = https://10.0.0.1:8200 ]
    [ "$(q .ipN2)" = 10.0.0.2 ]
    [ "$(q .operatorUrlOff)" = false ]
    [ "$(q .apiUrlOff)" = https://10.0.0.2:8200 ]
    [ "$(q .namedUrl)" = https://n2.example.test:8210 ]

    echo "== operators: keys from adminAccess, optional fields left out =="
    [ "$(q .sshAlice)" = '${aliceKey}' ]
    [ "$(q .sshBob)" = false ]
    [ "$(q .pinBob)" = false ]
    [ "$(q .keyFromFile)" = true ]
    [ "$(q .noCa)" = false ]
    [ "$(q .noTargets)" = false ]
    [ "$(q .explicitKeyOk)" = true ]
    [ "$(q .badKeyFails)" = true ]
    [ "$(q .pool)" = true ]

    echo "== the shipped validator accepts the file =="
    trust-ops roster validate "$onFile" --no-custodians
    # No pipe: `grep -q` exits at the first match and trust-ops then fails to print.
    trust-ops roster validate "$offFile" --no-custodians > off.out
    grep -q W_NO_API_CA off.out
    jq -e '.operators | length == 2' "$onFile" >/dev/null

    echo "== write renders roster.json and prints the pin =="
    ${on.write}/bin/write-roster site | tee write.out
    cmp site/roster.json "$onFile"
    grep -q "$(sha256sum site/roster.json | cut -d' ' -f1)" write.out
    trust-ops roster validate --no-custodians --site-dir site --roster-sha256 "$(sha256sum site/roster.json | cut -d' ' -f1)"

    echo "== the drift check passes for the committed roster, fails for a stale one =="
    test -e "$checkFresh"
    grep -q 'differs from the one derived' "$staleFails/testBuildFailure.log"
    grep -q '^-{}' "$staleFails/testBuildFailure.log"

    echo "inventory: PASS" > "$out/SUMMARY"
  ''
