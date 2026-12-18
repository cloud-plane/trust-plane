# SPDX-License-Identifier: Apache-2.0
#
# Root OpenBao: one Raft HA cluster on the Tier 1 nodes (design 4.2).
#
# The module only configures the daemon. Initialisation (exactly once, on the
# bootstrap node), key delivery to the TPMs, audit devices, mounts and policies
# are done by the day-0 ceremony and by CI (see docs/ROADMAP.md).
{
  config,
  lib,
  ...
}:
let
  cfg = config.trust.openbaoRoot;
  hostName = config.networking.hostName;
  cred = "/run/credentials/openbao.service";
in
{
  options.trust.openbaoRoot = {
    enable = lib.mkEnableOption "root OpenBao (Tier 1)";

    nodeId = lib.mkOption {
      type = lib.types.str;
      default = hostName;
      description = "Raft node id.";
    };

    joinPeers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "trust-node-01" ];
      description = ''
        Hosts to `retry_join`. Empty on the bootstrap node (the only one that
        is ever initialised); the other nodes list the bootstrap node.
      '';
    };

    apiPort = lib.mkOption {
      type = lib.types.port;
      default = 8200;
    };
    clusterPort = lib.mkOption {
      type = lib.types.port;
      default = 8201;
    };

    tls = {
      certFile = lib.mkOption {
        type = lib.types.path;
        description = "Server certificate chain (PEM), signed by the offline transport CA.";
      };
      keyFile = lib.mkOption {
        type = lib.types.path;
        description = "Private key (PEM). Loaded through systemd credentials, never read by the service user directly.";
      };
      caFile = lib.mkOption {
        type = lib.types.path;
        description = ''
          Trust anchor (offline root) used to verify the leader on `retry_join`
          and by local clients (`BAO_CACERT`). The API listener does not demand
          client certificates at the TLS layer; cert auth is enforced by the
          OpenBao auth mounts.
        '';
      };
    };

    operatorListener = {
      enable = lib.mkEnableOption ''
        the optional operator listener (design 12.9): a second listener that
        requires a client certificate from `clientTrustFile` in the TLS
        handshake, so `init` and `unseal` need a pinned operator certificate
        even while sealed. Off by default; the baseline sends them to the
        ordinary API listener
      '';
      port = lib.mkOption {
        type = lib.types.port;
        default = 8210;
        description = "API port of the operator listener.";
      };
      clusterPort = lib.mkOption {
        type = lib.types.port;
        default = 8211;
        description = "Cluster port OpenBao requires on every listener (assumption A24).";
      };
      clientTrustFile = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        description = ''
          Trust pool for client certificates (PEM bundle): the operators'
          pinned PIV certificates rendered from the roster (baseline of the
          hardening, assumption A27), or the admin CA under the admin-CA
          hardening (assumption A24). Loaded through systemd credentials, so a
          change takes effect when the service restarts.
        '';
      };
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Open the API and cluster ports. Prefer restricting them per source in nftables.";
    };

    auditDevices = lib.mkOption {
      type = lib.types.listOf (
        lib.types.submodule {
          options = {
            name = lib.mkOption {
              type = lib.types.str;
              description = "Audit device path (must be unique across the cluster).";
            };
            filePath = lib.mkOption {
              type = lib.types.str;
              description = "Log file of the file audit device.";
            };
          };
        }
      );
      default = [ ];
      description = ''
        File-based audit devices, created declaratively by OpenBao at unseal
        time (design 7.7 requires at least two, so the cluster keeps serving
        when one sink fails). OpenBao refuses to start if the configuration
        diverges from the stored audit table, so every node of the cluster
        must agree on these devices.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    services.openbao = {
      enable = true;
      settings = {
        ui = false;
        api_addr = "https://${hostName}:${toString cfg.apiPort}";
        cluster_addr = "https://${hostName}:${toString cfg.clusterPort}";

        listener = {
          api = {
            type = "tcp";
            address = "0.0.0.0:${toString cfg.apiPort}";
            cluster_address = "0.0.0.0:${toString cfg.clusterPort}";
            tls_cert_file = "${cred}/tls.crt";
            tls_key_file = "${cred}/tls.key";
            tls_min_version = "tls13";
            # Recovery without a human (design 8): once the root token is
            # revoked, a new one is generated from the unseal key through
            # the unauthenticated /v1/sys/generate-root endpoints.
            disable_unauthed_generate_root_endpoints = false;
          };
        }
        // lib.optionalAttrs cfg.operatorListener.enable {
          # Optional operator listener (design 12.9): the client certificate
          # is verified in the handshake, so it also guards `init` and
          # `unseal` while sealed. Nodes, SPIRE and CI keep using `api`.
          operator = {
            type = "tcp";
            address = "0.0.0.0:${toString cfg.operatorListener.port}";
            cluster_address = "0.0.0.0:${toString cfg.operatorListener.clusterPort}";
            tls_cert_file = "${cred}/tls.crt";
            tls_key_file = "${cred}/tls.key";
            tls_min_version = "tls13";
            tls_require_and_verify_client_cert = true;
            tls_client_ca_file = "${cred}/operator-clients.pem";
          };
        }
        // {
          # Local-only listener used by the unseal helper (design 4.3) and by
          # operator-driven manual unseal (design 11 D); present in both
          # models.
          local = {
            type = "unix";
            address = config.trust.tpmUnseal.openbaoSocket;
            socket_mode = "0600";
          };
        };

        storage.raft = {
          path = "/var/lib/openbao";
          node_id = cfg.nodeId;
        }
        // lib.optionalAttrs (cfg.joinPeers != [ ]) {
          retry_join = map (p: {
            leader_api_addr = "https://${p}:${toString cfg.apiPort}";
            leader_ca_cert_file = toString cfg.tls.caFile;
          }) cfg.joinPeers;
        };
      }
      # Declarative audit devices (design 7.7). OpenBao 2.7 parses `audit` as
      # a list of { type, description, path, options } objects and rejects the
      # key when present but empty, so it is merged only when a device is
      # configured; an empty object is rejected the same way. `path` is the
      # device's mount name (unique per device); the log file itself is
      # `options.file_path`, which the file backend requires (probed on 2.7.3:
      # `path` alone fails init with "file_path is required").
      // lib.optionalAttrs (cfg.auditDevices != [ ]) {
        audit = map (d: {
          type = "file";
          description = "file audit device ${d.name}";
          path = d.name;
          options.file_path = d.filePath;
        }) cfg.auditDevices;
      };
    };

    assertions = [
      {
        assertion = !cfg.operatorListener.enable || cfg.operatorListener.clientTrustFile != null;
        message = "trust.openbaoRoot.operatorListener.enable needs clientTrustFile (the pinned operator certificates).";
      }
    ];

    systemd.services.openbao.serviceConfig = {
      LoadCredential = [
        "tls.crt:${toString cfg.tls.certFile}"
        "tls.key:${toString cfg.tls.keyFile}"
      ]
      ++ lib.optional cfg.operatorListener.enable "operator-clients.pem:${toString cfg.operatorListener.clientTrustFile}";
      # Audit devices write here (two devices, see design 7.7).
      LogsDirectory = "openbao";
      LogsDirectoryMode = "0750";
    };

    networking.firewall.allowedTCPPorts = lib.mkIf cfg.openFirewall (
      [
        cfg.apiPort
        cfg.clusterPort
      ]
      ++ lib.optionals cfg.operatorListener.enable [
        cfg.operatorListener.port
        cfg.operatorListener.clusterPort
      ]
    );

    environment.variables = {
      BAO_ADDR = lib.mkDefault "https://${hostName}:${toString cfg.apiPort}";
      BAO_CACERT = lib.mkDefault (toString cfg.tls.caFile);
    };
  };
}
