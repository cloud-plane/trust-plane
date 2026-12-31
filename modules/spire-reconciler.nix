# SPDX-License-Identifier: Apache-2.0
#
# The SPIRE reconciler (design 14): the node follows the `main` of its site
# repository and writes the entries declared in `spire/<trust domain>.json` to
# the server on the same node. Enable it on one node of a site.
#
# The repository holds the declaration only: the signer keys, the repository,
# the trust domain and the federation peers come from this configuration.
# Alerts are journal entries of priority `err` from
# `trust-spire-reconciler.service`, starting with `ALERT:`.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.trust.spire.reconciler;
  server = config.services.spire.server;
  stateDir = "/var/lib/trust-spire";

  settings = pkgs.writeText "trust-spire.json" (
    builtins.toJSON {
      inherit (cfg) url branch peers;
      state_dir = stateDir;
      ssh_keys = cfg.signers.sshKeys;
      # interpolated, so that the file is part of the system closure
      gpg_key_files = map (key: "${key}") cfg.signers.gpgKeyFiles;
      trust_domain = server.settings.server.trust_domain;
      delete_limit = cfg.deleteLimit;
      stale_after_seconds = cfg.staleAfterSeconds;
      socket = server.settings.server.socket_path;
      spire_server = lib.getExe' server.package "spire-server";
    }
  );

  askpass = pkgs.writeShellScript "trust-spire-askpass" ''
    case "$1" in
      Username*) echo x-access-token ;;
      *) cat ${lib.escapeShellArg (toString cfg.tokenFile)} ;;
    esac
  '';

  # the unit and the operator run the same program with the same credential
  trust-spire = pkgs.writeShellApplication {
    name = "trust-spire";
    runtimeInputs = [
      pkgs.gitMinimal
      pkgs.gnupg
      pkgs.openssh
    ];
    text = ''
      ${lib.optionalString (cfg.sshKeyFile != null) ''
        export GIT_SSH_COMMAND=${
          lib.escapeShellArg (
            "ssh -F /dev/null -i ${lib.escapeShellArg cfg.sshKeyFile} -o IdentitiesOnly=yes"
            + " -o BatchMode=yes -o StrictHostKeyChecking=yes"
            # a server that stops answering counts as unreachable
            + " -o ConnectTimeout=20 -o ServerAliveInterval=10 -o ServerAliveCountMax=3"
            + " -o UserKnownHostsFile=${lib.escapeShellArg cfg.knownHostsFile}"
          )
        }
      ''}
      ${lib.optionalString (cfg.tokenFile != null) "export GIT_ASKPASS=${askpass}"}
      # the same over HTTPS: under 1 byte a second for a minute
      export GIT_HTTP_LOW_SPEED_LIMIT=1 GIT_HTTP_LOW_SPEED_TIME=60
      command=''${1:?usage: trust-spire verify|apply [--prune ID] [--max-deletions N]}
      shift
      exec ${lib.getExe cfg.package} spire "$command" --config ${settings} "$@"
    '';
  };
in
{
  options.trust.spire.reconciler = {
    enable = lib.mkEnableOption "the reconciler of declared SPIRE entries";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ../pkgs/trust-ops { };
      defaultText = "trust-ops";
      description = "The `trust-ops` to run.";
    };

    url = lib.mkOption {
      type = lib.types.str;
      example = "ssh://git@github.com/example/site.git";
      description = "Site repository. `ssh://` or `https://`.";
    };

    branch = lib.mkOption {
      type = lib.types.str;
      default = "main";
      description = "The protected branch, merged to with two approvals (design 7.5).";
    };

    sshKeyFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Read-only deploy key for an `ssh://` repository. A path on the node.";
    };

    knownHostsFile = lib.mkOption {
      type = lib.types.str;
      default = "/etc/ssh/ssh_known_hosts";
      description = "Host keys of the forge, for an `ssh://` repository.";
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
        description = "SSH public keys, any one of which may have signed the head of the branch.";
      };
      gpgKeyFiles = lib.mkOption {
        type = lib.types.listOf lib.types.path;
        default = [ ];
        description = "Armored GPG public keys, any one of which may have signed the head of the branch.";
      };
    };

    peers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = lib.attrNames ((server.settings.server.federation or { }).federates_with or { });
      defaultText = "the `federates_with` of the server";
      description = "Trust domains a declared entry may federate with.";
    };

    intervalSeconds = lib.mkOption {
      type = lib.types.ints.positive;
      default = 60;
      description = "How long after a run the next one starts.";
    };

    timeoutSeconds = lib.mkOption {
      type = lib.types.ints.positive;
      default = 300;
      description = ''
        How long a run may take before it is stopped and the unit fails. A run
        that hangs would keep the next one from starting.
      '';
    };

    deleteLimit = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 5;
      description = ''
        Managed entries a run may delete unattended. An operator raises it for
        one run with `trust-spire apply --max-deletions N`.
      '';
    };

    staleAfterSeconds = lib.mkOption {
      type = lib.types.ints.positive;
      default = 3600;
      description = ''
        How long the node may be unable to hold the head of the branch before
        it is alerted on.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = server.enable;
        message = "trust.spire.reconciler writes to the SPIRE server of its own node.";
      }
      {
        assertion = cfg.signers.sshKeys != [ ] || cfg.signers.gpgKeyFiles != [ ];
        message = "trust.spire.reconciler.signers: list at least one SSH or GPG key.";
      }
      {
        assertion = lib.hasPrefix "ssh://" cfg.url || lib.hasPrefix "https://" cfg.url;
        message = "trust.spire.reconciler.url must start with ssh:// or https://.";
      }
      {
        assertion = lib.hasPrefix "ssh://" cfg.url -> cfg.sshKeyFile != null;
        message = "trust.spire.reconciler.sshKeyFile is required for an ssh:// repository.";
      }
    ];

    environment.systemPackages = [ trust-spire ];

    systemd.timers.trust-spire-reconciler = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnActiveSec = cfg.intervalSeconds;
        OnUnitInactiveSec = cfg.intervalSeconds;
        AccuracySec = 1;
      };
    };

    systemd.services.trust-spire-reconciler = {
      description = "Reconciler of declared SPIRE entries";
      after = [
        "spire-server.service"
        "network-online.target"
      ];
      wants = [ "network-online.target" ];
      startLimitIntervalSec = 0;
      serviceConfig = {
        Type = "oneshot";
        # a oneshot unit has no start timeout of its own
        TimeoutStartSec = cfg.timeoutSeconds;
        ExecStart = "${lib.getExe trust-spire} apply";
        StateDirectory = "trust-spire";
        StateDirectoryMode = "0700";
        # it reads what the branch holds: nothing but its state is writable
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
      };
    };
  };
}
