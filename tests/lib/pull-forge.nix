# SPDX-License-Identifier: Apache-2.0
#
# A site's forge (git over SSH), CI and binary cache in one VM, for the tests of
# pull deployment (design 7.5).
{ pkgs }:
let
  snakeoil = import ./snakeoil-ssh.nix { inherit pkgs; };
in
{
  inherit snakeoil;

  # A public test key for the VM's binary cache. Never use it outside tests.
  cacheSecretKey = "trust-pull-test-1:0DdQCoBqUYG5pG3XQsq2l6hqgYh/tDvwyuPolvTWiSGgSGnLb6wrQRTbfIscJ3U0LES3zCHqQ+eL55f8PbrG8Q==";
  cachePublicKey = "trust-pull-test-1:oEhpy2+sK0EU23yLHCd1NCxEt8wh6kPni+eX/D26xvE=";

  module =
    { pkgs, ... }:
    {
      virtualisation.writableStore = true;
      nix.settings = {
        experimental-features = [
          "nix-command"
          "flakes"
        ];
        substituters = pkgs.lib.mkForce [ ];
      };
      users.users.git = {
        isNormalUser = true;
        openssh.authorizedKeys.keys = [ snakeoil.snakeOilEd25519PublicKey ];
      };
      services.openssh.enable = true;
      services.nginx = {
        enable = true;
        virtualHosts.forge.root = "/srv/cache";
      };
      networking.firewall.allowedTCPPorts = [ 80 ];
      environment.systemPackages = [ pkgs.git ];
    };
}
