# SPDX-License-Identifier: Apache-2.0
#
# Placeholder site data for the reference fleet: administrators and the
# management network. Replace in a real deployment.
{
  trust.adminAccess = {
    bastionSources = [ "10.0.1.0/24" ];
    users = {
      # REPLACE with the real named accounts and FIDO2 (sk-) keys.
      alice = {
        role = "operator";
        sshKeys = [
          "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t REPLACE-ME alice"
        ];
      };
      bob = {
        role = "admin";
        sshKeys = [ "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t REPLACE-ME bob" ];
      };
    };
  };
}
