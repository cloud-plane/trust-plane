# SPDX-License-Identifier: Apache-2.0
#
# A file that a site pins (the datastore CA of the rollout gate, the GPG key that
# signs `main`) enters the configuration as a file of its own (design 7.5), by
# evaluating a Tier 1 node. A path inside the site flake instead changes with every commit, and with it every closure: a commit that
# touches no node would still be deployed to all of them. No VM.
{
  self,
  pkgs,
  ...
}:
let
  # A file of this flake's source stands for one in a site's source.
  config =
    (self.lib.mkFleet {
      nodes = {
        node1.address = "127.0.0.1";
        node2.address = "127.0.0.2";
        node3.address = "127.0.0.3";
      };
      extraModules = [
        {
          trust.spireDb.etcdTls.caFile = ../flake.nix;
          trust.pull = {
            enable = true;
            url = "https://forge.invalid/site.git";
            signers.gpgKeyFiles = [ ../flake.nix ];
            cache = {
              url = "http://cache.invalid";
              publicKey = "unused:AAAA";
            };
          };
        }
      ];
    }).nixosConfigurations.node1.config;
  source = builtins.unsafeDiscardStringContext (toString ../.);
in
pkgs.runCommand "trust-pull-pinned-ca"
  {
    caFile = config.trust.pull.rollout.etcd.caFile;
    health = config.trust.pull.rollout.healthCommand;
    gpgKeys = config.services.comin.gpgPublicKeyPaths;
  }
  ''
    echo "gate etcd CA: $caFile"
    if grep -qF ${source}/ <<<"$caFile" || grep -F ${source}/ "$health"; then
      echo "the pinned CA is named by its place in the site source" >&2
      exit 1
    fi
    echo "signer GPG keys: $gpgKeys"
    if grep -qF ${source}/ <<<"$gpgKeys"; then
      echo "a signer key is named by its place in the site source" >&2
      exit 1
    fi
    echo "pull-pinned-ca: PASS" > $out
  ''
