# SPDX-License-Identifier: Apache-2.0
#
# Which node of a fleet runs the SPIRE reconciler, and where the Tier 1 profile
# takes its repository from (design 14.4). Evaluation only; a run on the profile
# is in `tier1-cluster`.
{
  self,
  lib,
  pkgs,
  ...
}:
let
  fleetWith =
    args: extra:
    self.lib.mkFleet (
      {
        nodes = {
          n1.address = "10.0.0.1";
          n2.address = "10.0.0.2";
        };
        extraModules = [ { system.stateVersion = "25.11"; } ] ++ extra;
      }
      // args
    );
  pull = {
    trust.pull = {
      enable = true;
      url = "ssh://git@forge.invalid/site.git";
      sshKeyFile = "/var/lib/trust/pull/key";
      knownHostsFile = "/var/lib/trust/pull/known_hosts";
      tokenFile = "/var/lib/trust/pull/token";
      signers.sshKeys = [ "ssh-ed25519 AAAA test" ];
      signers.gpgKeyFiles = [ ./fixtures/operator-trust/alice.pem ];
      cache = {
        url = "http://cache.invalid";
        publicKey = "k:AAAA";
      };
    };
  };
  of = fleet: node: fleet.nixosConfigurations.${node}.config.trust.spire.reconciler;
  named = fleetWith { spireReconcilerNode = "n2"; } [ pull ];
  r = of named "n2";
  overridden = of (fleetWith { spireReconcilerNode = "n2"; } [
    pull
    { trust.spire.reconciler.url = "https://forge.invalid/other.git"; }
  ]) "n2";

  expect = {
    "no node runs it unless named" =
      !(of (fleetWith { } [ pull ]) "n1").enable && !(of (fleetWith { } [ pull ]) "n2").enable;
    "the named node runs it" = r.enable;
    "no other node does" = !(of named "n1").enable;
    "it follows the repository that pull follows" = r.url == pull.trust.pull.url;
    "with the same read key" = r.sshKeyFile == pull.trust.pull.sshKeyFile;
    "and host keys" = r.knownHostsFile == pull.trust.pull.knownHostsFile;
    "and token" = r.tokenFile == pull.trust.pull.tokenFile;
    "and SSH signers" = r.signers.sshKeys == pull.trust.pull.signers.sshKeys;
    "and GPG signers" = r.signers.gpgKeyFiles == pull.trust.pull.signers.gpgKeyFiles;
    "a site can point it elsewhere" = overridden.url == "https://forge.invalid/other.git";
    "an unknown node is refused" =
      !(builtins.tryEval (fleetWith { spireReconcilerNode = "n3"; } [ pull ]).names).success;
  };
  failed = lib.attrNames (lib.filterAttrs (_: ok: !ok) expect);
in
pkgs.runCommand "trust-tier1-reconciler" { failed = lib.concatStringsSep "\n" failed; } ''
  if [ -n "$failed" ]; then
    printf 'FAIL: not true:\n%s\n' "$failed"
    exit 1
  fi
  touch "$out"
''
