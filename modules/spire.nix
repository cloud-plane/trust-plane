# SPDX-License-Identifier: Apache-2.0
#
# SPIRE server and agent wiring (design 3, 4.4).
#
# The signing CA comes from the root OpenBao `pki-spire` mount through the
# `vault` UpstreamAuthority (cert auth with the node identity, not a SPIRE JWT).
# The `spire` VM test covers the server and one agent on a single node.
#
# Certificates and keys reach the server as systemd credentials: it runs as a
# dynamic user and cannot read root-only files. A renewed file therefore takes
# effect only when `spire-server.service` restarts.
#
# The server's own CA key is kept on disk, so that it can restart while OpenBao
# is down, for as long as that CA is valid.
#
# No node attestor is chosen here; the site configures one on both sides.
{
  config,
  lib,
  ...
}:
let
  cfg = config.trust.spire;
  # Expanded by SPIRE at start (`services.spire.server.expandEnv`).
  cred = "$CREDENTIALS_DIRECTORY";
in
{
  imports = [ ./spire-reconciler.nix ];

  options.trust.spire = {
    server = {
      enable = lib.mkEnableOption "SPIRE server (Tier 1)";
      bindAddress = lib.mkOption {
        type = lib.types.str;
        default = "0.0.0.0";
      };
      database = {
        host = lib.mkOption {
          type = lib.types.str;
          default = "localhost";
          description = ''
            Database host(s); a comma-separated list is accepted. The name must
            match a SAN of the database server certificate (sslmode=verify-full).
          '';
        };
        sslCert = lib.mkOption { type = lib.types.str; };
        sslKey = lib.mkOption { type = lib.types.str; };
        sslRootCert = lib.mkOption { type = lib.types.str; };
      };
      upstream = {
        address = lib.mkOption {
          type = lib.types.str;
          example = "https://trust-node-01:8200";
        };
        caCertPath = lib.mkOption { type = lib.types.str; };
        clientCertPath = lib.mkOption { type = lib.types.str; };
        clientKeyPath = lib.mkOption { type = lib.types.str; };
        pkiMount = lib.mkOption {
          type = lib.types.str;
          default = "pki-spire";
        };
        certAuthRole = lib.mkOption {
          type = lib.types.str;
          default = "spire-server";
        };
      };
    };

    agent = {
      enable = lib.mkEnableOption "SPIRE agent";
      serverAddress = lib.mkOption { type = lib.types.str; };
      trustBundlePath = lib.mkOption { type = lib.types.str; };
    };
  };

  config = lib.mkMerge [
    (lib.mkIf cfg.server.enable {
      services.spire.server = {
        enable = true;
        settings = {
          server = {
            bind_address = cfg.server.bindAddress;
            bind_port = 8081;
            trust_domain = config.trust.domain;
            log_level = "INFO";
            # Short CA lifetime: rotation at half-life, tolerates days of
            # OpenBao outage (design 3.2).
            ca_ttl = "168h";
            default_x509_svid_ttl = "1h";
          };
          plugins = {
            DataStore.sql.plugin_data = {
              database_type = "postgres";
              connection_string = lib.concatStringsSep " " [
                "host=${cfg.server.database.host}"
                "dbname=spire"
                # DB role; the client certificate CN `spire-server` is
                # mapped to it by pg_ident (see spire-db.nix).
                "user=spire"
                "target_session_attrs=read-write"
                "sslmode=verify-full"
                "sslcert=${cred}/db.crt"
                "sslkey=${cred}/db.key"
                "sslrootcert=${cred}/db-ca.pem"
              ];
            };
            # The CA is issued upstream and lives for `ca_ttl`; a restart must
            # not depend on OpenBao to get another.
            KeyManager.disk.plugin_data.keys_path = "$STATE_DIRECTORY/keys.json";
            UpstreamAuthority.vault.plugin_data = {
              vault_addr = cfg.server.upstream.address;
              ca_cert_path = "${cred}/upstream-ca.pem";
              pki_mount_point = cfg.server.upstream.pkiMount;
              cert_auth = {
                cert_auth_mount_point = "cert";
                cert_auth_role_name = cfg.server.upstream.certAuthRole;
                client_cert_path = "${cred}/upstream.crt";
                client_key_path = "${cred}/upstream.key";
              };
            };
          };
        };
      };

      systemd.services.spire-server = {
        serviceConfig = {
          LoadCredential = [
            "db.crt:${cfg.server.database.sslCert}"
            "db.key:${cfg.server.database.sslKey}"
            "db-ca.pem:${cfg.server.database.sslRootCert}"
            "upstream-ca.pem:${cfg.server.upstream.caCertPath}"
            "upstream.crt:${cfg.server.upstream.clientCertPath}"
            "upstream.key:${cfg.server.upstream.clientKeyPath}"
          ];
          # OpenBao may still be sealed: keep trying.
          RestartSec = 10;
        };
        unitConfig.StartLimitIntervalSec = 0;
      };
    })

    (lib.mkIf cfg.agent.enable {
      services.spire.agent = {
        enable = true;
        settings = {
          agent = {
            server_address = cfg.agent.serverAddress;
            server_port = 8081;
            trust_domain = config.trust.domain;
            trust_bundle_path = cfg.agent.trustBundlePath;
          };
          plugins = {
            KeyManager.memory.plugin_data = { };
            WorkloadAttestor.systemd.plugin_data = { };
            WorkloadAttestor.unix.plugin_data = { };
          };
        };
      };

      # An agent that lacks its attestor certificate exits at once: without
      # this, the start limit leaves it failed when the file arrives.
      systemd.services.spire-agent = {
        serviceConfig.RestartSec = 10;
        unitConfig.StartLimitIntervalSec = 0;
      };
    })
  ];
}
