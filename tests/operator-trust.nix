# SPDX-License-Identifier: Apache-2.0
#
# `lib.mkOperatorTrust` (design 12.9): the roster's pinned operator
# certificates become the operator listener's trust pool, and only if each file
# matches its pin. Fixtures are public self-signed leaves (no keys) in
# `fixtures/operator-trust`. Checked:
#
#  - the pool holds exactly the pinned operators' certificates;
#  - an operator without a pin is left out of the pool;
#  - a certificate that does not match its pin fails the build;
#  - a CA certificate is refused (leaf pinning only);
#  - a pin without a certificate, a certificate without a pin and an empty pool
#    fail at evaluation;
#  - `mkFleet { operatorTrustFile }` enables the listener on every node.
{
  self,
  lib,
  pkgs,
  ...
}:
let
  fx = ./fixtures/operator-trust;
  alicePin = "cbc1c9583eb7e77d6fb929c337209893898a41c5c1ddb46972b3bf869ad2b154";
  bobPin = "007364356cec3bd738c0398a2aadb3ae2a7e8db48668e7cf91cf48599f8d1847";
  caPin = "26e800f19311297e817c4ae0abe468dfc34d7949ef5a82c1fb1d071931c85525";

  op = name: pin: {
    inherit name;
    role = "admin";
    operator_cert_sha256 = pin;
  };
  manifestOf = ops: { operators = ops; };
  build = manifest: certs: self.lib.mkOperatorTrust { inherit pkgs manifest certs; };

  good =
    build
      (manifestOf [
        (op "alice" alicePin)
        (op "bob" bobPin)
        {
          name = "carol";
          role = "custodian";
        }
      ])
      {
        alice = fx + "/alice.pem";
        bob = fx + "/bob.pem";
      };

  # Pin written with colons and upper case, as openssl prints it.
  colonPin = lib.concatStringsSep ":" (
    lib.genList (i: lib.toUpper (builtins.substring (2 * i) 2 alicePin)) 32
  );
  colon = build (manifestOf [ (op "alice" colonPin) ]) { alice = fx + "/alice.pem"; };

  swapped = build (manifestOf [ (op "alice" alicePin) ]) { alice = fx + "/bob.pem"; };
  asCa = build (manifestOf [ (op "ca" caPin) ]) { ca = fx + "/ca.pem"; };

  fails = expr: !(builtins.tryEval (builtins.deepSeq expr.drvPath true)).success;
  missingCert = build (manifestOf [ (op "alice" alicePin) ]) { };
  extraCert = build (manifestOf [ (op "alice" alicePin) ]) {
    alice = fx + "/alice.pem";
    bob = fx + "/bob.pem";
  };
  emptyPool = build (manifestOf [
    {
      name = "carol";
      role = "custodian";
    }
  ]) { };

  fleet = self.lib.mkFleet {
    nodes.n1 = {
      address = "10.0.0.1";
      modules = [ { system.stateVersion = "25.11"; } ];
    };
    operatorTrustFile = good;
  };
  fleetOff = self.lib.mkFleet {
    nodes.n1 = {
      address = "10.0.0.1";
      modules = [ { system.stateVersion = "25.11"; } ];
    };
  };
  listenerOf = f: f.nixosConfigurations.n1.config.trust.openbaoRoot.operatorListener;
in
pkgs.runCommand "trust-operator-trust"
  {
    nativeBuildInputs = [ pkgs.openssl ];
    inherit good colon;
    swappedFails = pkgs.testers.testBuildFailure swapped;
    asCaFails = pkgs.testers.testBuildFailure asCa;
    evalFails = builtins.toJSON {
      missingCert = fails missingCert;
      extraCert = fails extraCert;
      emptyPool = fails emptyPool;
    };
    fleetOn = builtins.toJSON {
      enable = (listenerOf fleet).enable;
      sameFile = toString (listenerOf fleet).clientTrustFile == toString good;
    };
    fleetOffEnable = builtins.toJSON (listenerOf fleetOff).enable;
  }
  ''
    mkdir -p "$out"

    echo "== the pool holds exactly the pinned certificates =="
    [ "$(grep -c 'BEGIN CERTIFICATE' "$good")" = 2 ]
    subjects=$(openssl crl2pkcs7 -nocrl -certfile "$good" | openssl pkcs7 -print_certs | grep '^subject')
    echo "$subjects"
    echo "$subjects" | grep -q 'CN *= *alice'
    echo "$subjects" | grep -q 'CN *= *bob'
    if echo "$subjects" | grep -q carol; then
      echo "FAIL: un-pinned operator in the pool"; exit 1
    fi
    [ "$(grep -c 'BEGIN CERTIFICATE' "$colon")" = 1 ]

    echo "== mismatching pin and CA certificate fail the build =="
    grep -q 'does not match roster pin' "$swappedFails/testBuildFailure.log"
    grep -q 'certificate is a CA' "$asCaFails/testBuildFailure.log"

    echo "== evaluation-time refusals =="
    [ "$(echo "$evalFails" | ${pkgs.jq}/bin/jq -r 'all(.[]; . == true)')" = true ]

    echo "== mkFleet wiring =="
    [ "$(echo "$fleetOn" | ${pkgs.jq}/bin/jq -r '.enable and .sameFile')" = true ]
    [ "$fleetOffEnable" = false ]

    echo "operator-trust: PASS" > "$out/SUMMARY"
  ''
