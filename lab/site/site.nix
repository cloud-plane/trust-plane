# SPDX-License-Identifier: Apache-2.0
#
# Every difference between the lab and a production site is in this file (and
# the virtual disk layout in hardware.nix).
{ lib, pkgs, ... }:
let
  lab = builtins.fromJSON (builtins.readFile ./lab.json);
in
{
  # The libvirt host stands in for the bastion and the CI runner.
  trust.adminAccess = {
    bastionSources = [ "${lab.gateway}/32" ];
    users.alice = {
      role = "admin";
      # FIDO2 when a security key was present at `create`, else a software key.
      sshKeys = [ lab.adminKey ];
    };
  };
  users.users.deploy.openssh.authorizedKeys.keys = [ lab.automationKey ];

  # Manual unseal (design 11 D): custodians unseal with their shares.
  trust.tpmUnseal.enable = false;

  # The datastore CAs, once OpenBao has made them (design 13.5).
  trust.spireDb.tls.caFile = lib.mkIf (builtins.pathExists ./pki/pki-db.pem) ./pki/pki-db.pem;
  trust.spireDb.etcdTls.caFile = lib.mkIf (builtins.pathExists ./pki/pki-etcd.pem) ./pki/pki-etcd.pem;

  # Pull deployment (design 7.5), once `trust-lab pull` has made a forge and a
  # cache on the lab host. A real site uses its forge and its CI for both.
  trust.pull = lib.mkIf (lab ? pull) {
    enable = true;
    inherit (lab.pull) url;
    sshKeyFile = "/var/lib/trust/pull/key";
    knownHostsFile = toString (pkgs.writeText "known_hosts" "${lab.pull.knownHost}\n");
    signers.sshKeys = [ lab.pull.signer ];
    cache = { inherit (lab.pull.cache) url publicKey; };
    pollSeconds = 30;
    rollout = {
      enable = true;
      # short, so that the alert can be watched
      staleAfterSeconds = 900;
    };
  };

  # A real site has DNS. Exactly one address per name.
  networking.hosts = lib.mapAttrs' (name: node: lib.nameValuePair node.address [ name ]) lab.nodes;
}
