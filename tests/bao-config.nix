# SPDX-License-Identifier: Apache-2.0
#
# The identities of `lib.mkBaoConfig`: what it derives for them and what it
# refuses. What the logins may do on a real OpenBao is `trust-ops-e2e`.
{ self, pkgs, ... }:
let
  inherit (pkgs) lib;
  alice = ./fixtures/operator-trust/alice.pem;
  bob = ./fixtures/operator-trust/bob.pem;
  emergency = ./fixtures/identities/emergency.pem;
  make =
    identities:
    self.lib.mkBaoConfig {
      inherit pkgs identities;
      fleet = {
        names = [ "node-01" ];
        nixosConfigurations.node-01.config.trust.openbaoRoot.auditDevices = [ ];
      };
      transportCa = ./fixtures/operator-trust/ca.pem;
    };
  refused = identities: !(builtins.tryEval (make identities).config.objects).success;
  declared =
    (make {
      admins.alice = {
        certificate = alice;
        operator = true;
      };
      ci = bob;
      inherit emergency;
    }).config;
  login = name: declared.objects."auth/cert/certs/${name}";
  results = {
    admin =
      (login "alice").token_policies == [
        "bao-verify"
        "bao-operator"
      ];
    writer = (login "ci").token_policies == [ "bao-ci" ] && (login "ci").token_max_ttl == 900;
    none = !((make null).config.policies ? bao-ci);
    noEmergency = refused { ci = bob; };
    shared = refused {
      ci = bob;
      emergency = bob;
    };
    takenName = refused {
      admins.node-node-01.certificate = alice;
      ci = bob;
      inherit emergency;
    };
  };
  failed = lib.attrNames (lib.filterAttrs (_: ok: !ok) results);
  # a CA in place of a leaf fails the build of the file
  ca =
    pkgs.testers.testBuildFailure
      (make {
        ci = ./fixtures/operator-trust/ca.pem;
        inherit emergency;
      }).file;
in
assert lib.assertMsg (failed == [ ]) "bao-config: ${toString failed}";
pkgs.runCommand "bao-config-identities" { } ''
  grep -q 'identity ci: the certificate is a CA' ${ca}/testBuildFailure.log
  touch "$out"
''
