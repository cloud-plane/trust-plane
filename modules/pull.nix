# SPDX-License-Identifier: Apache-2.0
#
# Pull deployment (design 7.5): the node follows the `main` of its site
# repository with `comin` and builds nothing. Exported as `nixosModules.pull`,
# which also brings the `comin` module.
#
# The site supplies the repository, a read credential, the signer keys and the
# binary cache. A deployment waits for root to confirm it
# (`comin confirmation accept`), or for the rollout gate, `rollout`, which
# confirms on one node of the cluster at a time. Each node alerts when it falls
# behind; with an etcd configured it also reports its revisions there.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.trust.pull;
  # go-git logs in as the configured user, not as the one in the URL
  urlUser = builtins.match "(ssh|https)://([^@/]+)@.*" cfg.url;
  # With a token the forges accept any name, but not none
  forgeUser =
    if urlUser != null then
      lib.elemAt urlUser 1
    else if cfg.sshKeyFile != null then
      "git"
    else
      "x-access-token";

  trust-rollout = pkgs.callPackage ../pkgs/trust-rollout {
    protoDir = "${config.services.comin.package.src}/pkg/protobuf";
    configFile = pkgs.writeText "trust-rollout.json" (
      builtins.toJSON {
        node = config.networking.hostName;
        inherit (cfg.rollout)
          reportSeconds
          staleAfterSeconds
          peers
          runningSystem
          revisionPrefix
          healthCommand
          healthTimeoutSeconds
          deployTimeoutSeconds
          lockKey
          ;
        inherit (cfg.rollout.etcd)
          endpoints
          caFile
          certFile
          keyFile
          ;
      }
    );
  };

  etcdFile =
    what:
    lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "${what} for etcd. A path on the node.";
    };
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

    rollout = {
      enable = lib.mkEnableOption "the rollout gate, which confirms deployments on one node at a time";

      etcd = {
        endpoints = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [ ];
          description = ''
            etcd of the cluster, which holds the rollout lock and the revision
            reports. Without it a node only alerts on itself.
          '';
        };
        caFile = etcdFile "CA certificate";
        certFile = etcdFile "Client certificate";
        keyFile = etcdFile "Client key";
      };

      healthCommand = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = ''
          Program that exits 0 when the cluster and this node are healthy.
          Run before a deployment and, until it passes, after it.
        '';
      };

      healthTimeoutSeconds = lib.mkOption {
        type = lib.types.ints.positive;
        default = 600;
        description = "How long the cluster may take to become healthy after a deployment.";
      };

      deployTimeoutSeconds = lib.mkOption {
        type = lib.types.ints.positive;
        default = 1800;
        description = "How long a deployment may take.";
      };

      reportSeconds = lib.mkOption {
        type = lib.types.ints.positive;
        default = 60;
        description = "How often the node publishes its revisions to etcd.";
      };

      staleAfterSeconds = lib.mkOption {
        type = lib.types.ints.positive;
        default = 3600;
        description = ''
          How long a node may stay behind the head of `main`, or stay silent,
          before it is alerted on. Alerts are journal entries of priority `err`
          from `trust-rollout-report.service`, starting with `ALERT:`.
        '';
      };

      peers = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = ''
          Host names that are expected to report. One that never has is alerted
          on, as one that stops is.
        '';
      };

      revisionPrefix = lib.mkOption {
        type = lib.types.str;
        default = "/trust/rollout/revisions/";
        description = "etcd prefix of the revision reports, one key per node.";
      };

      runningSystem = lib.mkOption {
        type = lib.types.str;
        default = "/run/current-system";
        internal = true;
        description = "Link to the running closure; VM tests stand in another.";
      };

      lockKey = lib.mkOption {
        type = lib.types.str;
        default = "/trust/rollout/lock";
        description = "etcd key of the rollout lock.";
      };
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
      {
        assertion =
          cfg.rollout.enable -> cfg.rollout.etcd.endpoints != [ ] && cfg.rollout.healthCommand != null;
        message = "trust.pull.rollout needs etcd.endpoints and a healthCommand.";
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
          // lib.optionalAttrs (cfg.sshKeyFile != null || cfg.tokenFile != null) { username = forgeUser; };
          branches = {
            main.name = "main";
            # a testing branch deploys commits that were never merged
            testing.name = "";
          };
          poller.period = cfg.pollSeconds;
        }
      ];
      # interpolated, as the pinned CA of the gate: see tier1-profile.nix
      gpgPublicKeyPaths = map (key: "${key}") cfg.signers.gpgKeyFiles;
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

    environment.systemPackages = [ trust-rollout ];

    systemd.timers.trust-rollout-report = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnActiveSec = cfg.rollout.reportSeconds;
        OnUnitActiveSec = cfg.rollout.reportSeconds;
        AccuracySec = 1;
      };
    };

    # apart from the gate, so that a gate stuck in a deployment does not stop it
    systemd.services.trust-rollout-report = {
      description = "Revision report and staleness alert of pull deployment";
      after = [ "comin.service" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${lib.getExe' trust-rollout "trust-rollout"} report";
        StateDirectory = "trust-rollout";
      };
    };

    systemd.services.trust-rollout = lib.mkIf cfg.rollout.enable {
      description = "Rollout gate of pull deployment";
      wantedBy = [ "multi-user.target" ];
      after = [ "comin.service" ];
      # a switch is what it watches; the new version starts at the next boot
      restartIfChanged = false;
      serviceConfig = {
        ExecStart = "${lib.getExe' trust-rollout "trust-rollout"} run";
        StateDirectory = "trust-rollout";
        Restart = "always";
        RestartSec = 10;
      };
    };
  };
}
