# SPDX-License-Identifier: Apache-2.0
#
# Every difference between the lab and a production site is in this file (and
# the virtual disk layout in hardware.nix).
{ lib, ... }:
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

  # A real site has DNS. Exactly one address per name.
  networking.hosts = lib.mapAttrs' (name: node: lib.nameValuePair node.address [ name ]) lab.nodes;
}
