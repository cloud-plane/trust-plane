# SPDX-License-Identifier: Apache-2.0
#
# Pull deployment (design 7.5): the node follows the `main` of its site
# repository with `comin` and builds nothing. Exported as `nixosModules.pull`,
# which also brings the `comin` module.
#
# The site supplies the repository, a read credential, the signer keys and the
# binary cache. A deployment waits for root to confirm it
# (`comin confirmation accept`); the rollout gate that would confirm it across
# the cluster is not implemented.
{ config, lib, ... }:
let
  cfg = config.trust.pull;
  # go-git logs in as the configured user, not as the one in the URL
  urlUser = builtins.match "ssh://([^@/]+)@.*" cfg.url;
  sshUser = if urlUser == null then "git" else lib.head urlUser;
in
{
  options.trust.pull = {
    enable = lib.mkEnableOption "pull deployment from the site repository";

    url = lib.mkOption {
      type = lib.types.str;
      example = "ssh://git@github.com/example/site.git";
      description = "Site repository. `ssh://` or `https://`.";
    };

    sshKeyFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Read-only deploy key for an `ssh://` repository. A path on the node.";
    };

    knownHostsFile = lib.mkOption {
      type = lib.types.str;
      default = "/etc/ssh/ssh_known_hosts";
      description = ''
        Host keys of the forge, for an `ssh://` repository. `comin` rejects the
        whole file when one line has a key type it does not know, such as the
        post-quantum types of recent OpenSSH: list the `ssh-ed25519` key only
        (`ssh-keyscan -t ed25519`).
      '';
    };

    tokenFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Read-only access token for an `https://` repository. A path on the node.";
    };

    signers = {
      sshKeys = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "SSH public keys, any one of which may have signed the head of `main`.";
      };
      gpgKeyFiles = lib.mkOption {
        type = lib.types.listOf lib.types.path;
        default = [ ];
        description = "Armored GPG public keys, any one of which may have signed the head of `main`.";
      };
    };

    cache = {
      url = lib.mkOption {
        type = lib.types.str;
        description = "The site's binary cache, which its CI fills. The only substituter of the node.";
      };
      publicKey = lib.mkOption {
        type = lib.types.str;
        description = "Public key the cache signs with.";
      };
    };

    pollSeconds = lib.mkOption {
      type = lib.types.ints.positive;
      default = 60;
      description = "How often the repository is fetched.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        # without a key `comin` accepts unsigned commits
        assertion = cfg.signers.sshKeys != [ ] || cfg.signers.gpgKeyFiles != [ ];
        message = "trust.pull.signers: list at least one SSH or GPG key.";
      }
      {
        assertion = lib.hasPrefix "ssh://" cfg.url || lib.hasPrefix "https://" cfg.url;
        message = "trust.pull.url must start with ssh:// or https://.";
      }
      {
        assertion = lib.hasPrefix "ssh://" cfg.url -> cfg.sshKeyFile != null;
        message = "trust.pull.sshKeyFile is required for an ssh:// repository.";
      }
    ];

    services.comin = {
      enable = true;
      remotes = [
        {
          name = "site";
          inherit (cfg) url;
          auth = {
            ssh_deploy_key_path = lib.optionalString (cfg.sshKeyFile != null) cfg.sshKeyFile;
            ssh_known_hosts_path = lib.optionalString (cfg.sshKeyFile != null) cfg.knownHostsFile;
            access_token_path = lib.optionalString (cfg.tokenFile != null) cfg.tokenFile;
          }
          // lib.optionalAttrs (cfg.sshKeyFile != null) { username = sshUser; };
          branches = {
            main.name = "main";
            # a testing branch deploys commits that were never merged
            testing.name = "";
          };
          poller.period = cfg.pollSeconds;
        }
      ];
      gpgPublicKeyPaths = map toString cfg.signers.gpgKeyFiles;
      sshAllowedSignersPath = lib.mkIf (cfg.signers.sshKeys != [ ]) (
        toString (
          builtins.toFile "trust-pull-signers" (
            lib.concatMapStrings (key: "site ${key}\n") cfg.signers.sshKeys
          )
        )
      );
      deployConfirmer.mode = "manual";
      # `comin` opens its socket to the group `users` by default
      grpc.unix_socket_group = "root";
    };

    nix.settings = {
      substituters = lib.mkForce [ cfg.cache.url ];
      trusted-public-keys = [ cfg.cache.publicKey ];
      # A root of trust node does not compile. NixOS marks the system closure
      # and unit files `allowSubstitutes = false`, hence the second setting.
      max-jobs = 0;
      always-allow-substitutes = true;
    };
  };
}
