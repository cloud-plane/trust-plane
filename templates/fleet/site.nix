# SPDX-License-Identifier: Apache-2.0
#
# Site data applied to every node: administrators, keys, management network.
{
  trust.adminAccess = {
    # Networks the bastion / CI runner connect from.
    bastionSources = [ "10.0.1.0/24" ];
    users = {
      # Named accounts with FIDO2 (sk-) keys only.
      alice = {
        role = "admin";
        sshKeys = [ "sk-ssh-ed25519@openssh.com AAAA... alice" ];
      };
    };
  };

  # CI runner key for colmena deployments.
  users.users.deploy.openssh.authorizedKeys.keys = [ ];
}
