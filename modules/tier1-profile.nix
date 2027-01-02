# SPDX-License-Identifier: Apache-2.0
#
# Tier 1 (trust plane) node baseline, exported as `nixosModules.tier1`.
#
# Enables and wires every trust-plane service and the deploy account. It sets
# no site data: the consumer supplies `trust.adminAccess.users` and
# `.bastionSources` (and hardware, networking, TLS material) in its own
# modules. Requires the lanzaboote module (added by `lib.mkFleet`).
{
  config,
  lib,
  pkgs,
  ...
}:
let
  nodes = lib.attrNames config.trust.spireDb.nodes;
  etcd = config.trust.nodeCerts.certs.etcd;

  # What the rollout gate asks before and after a deployment (design 7.5):
  # every etcd member, a Patroni leader with all replicas streaming, every
  # OpenBao unsealed, and this node's SPIRE server. A peer's SPIRE server is
  # checked by the peer before it gives the lock back.
  clusterHealth = pkgs.writeShellApplication {
    name = "trust-cluster-health";
    runtimeInputs = [
      config.services.etcd.package
      pkgs.patroni
      pkgs.curl
      pkgs.jq
      pkgs.spire.server
    ];
    text = ''
      etcdctl --endpoints=https://${config.networking.hostName}:2379 \
        --cacert=${"${config.trust.spireDb.etcdTls.caFile}"} \
        --cert=${toString etcd.certFile} --key=${toString etcd.keyFile} \
        endpoint health --cluster

      patronictl -c ${config.environment.sessionVariables.PATRONICTL_CONFIG_FILE} list -f json | jq -e '
        ([.[] | select(.Role == "Leader" and .State == "running")] | length) == 1
        and ([.[] | select(.Role != "Leader" and .State == "streaming")] | length) == ${
          toString (lib.length nodes - 1)
        }
      ' > /dev/null

      for node in ${lib.escapeShellArgs nodes}; do
        curl --fail --silent --show-error --max-time 10 -o /dev/null \
          --cacert /var/lib/trust/tls/root.pem \
          "https://$node:8200/v1/sys/health?standbyok=true"
      done

      spire-server healthcheck -socketPath ${config.services.spire.server.settings.server.socket_path}
    '';
  };
in
{
  # Measured boot (design 4.3).
  imports = [ ./measured-boot.nix ];

  system.stateVersion = lib.mkDefault "26.05";

  # Never swap secrets to disk.
  swapDevices = lib.mkForce [ ];

  # --- Trust plane services -------------------------------------------------
  # TPM auto-unseal (design 4.3) is the Tier 1 baseline; sites running the
  # operator-driven model (design 11 D, docs/development/operator-unseal.md)
  # opt out with a plain `trust.tpmUnseal.enable = false`.
  trust.tpmUnseal = {
    enable = lib.mkDefault true;
    policyPcrs = lib.mkDefault [ "7" ]; # + signed PCR 11 policy once implemented
    lockPcr = lib.mkDefault "14";
  };

  trust.openbaoRoot = {
    enable = true;
    # Raft peers must reach 8200/8201 on each other. Tighten to per-source
    # nftables rules once the management network is final.
    openFirewall = true;
    # Two audit devices (design 7.7), declared before init: they are created
    # when the active node is unsealed with them configured.
    auditDevices = lib.mkDefault [
      {
        name = "file-1";
        filePath = "/var/log/openbao/audit-1.log";
      }
      {
        name = "file-2";
        filePath = "/var/log/openbao/audit-2.log";
      }
    ];
    # Offline-signed transport certificates, provisioned by the ceremony.
    tls = {
      certFile = "/var/lib/trust/tls/server.chain.pem";
      keyFile = "/var/lib/trust/tls/server.key";
      caFile = "/var/lib/trust/tls/root.pem";
    };
  };

  # etcd and PostgreSQL each trust their own CA and nothing else (design 13.5).
  # OpenBao makes both (`trust-ops bao generate-ca`); the site pins the public
  # certificates, for example
  # `trust.spireDb.tls.caFile = ./pki/pki-db.pem;`. Until the files are there
  # the services do not start.
  trust.spireDb = {
    enable = true;
    tls = {
      inherit (config.trust.nodeCerts.certs.db) certFile keyFile;
      caFile = lib.mkDefault "/var/lib/trust/tls/pki-db.pem";
    };
    etcdTls = {
      inherit (config.trust.nodeCerts.certs.etcd) certFile keyFile;
      caFile = lib.mkDefault "/var/lib/trust/tls/pki-etcd.pem";
    };
  };

  trust.spire.server = {
    enable = true;
    database = {
      # Every DB node; the driver picks the read-write leader. Each node's
      # certificate carries its own name, so verify-full works per host.
      host = lib.concatStringsSep "," (lib.attrNames config.trust.spireDb.nodes);
      sslCert = config.trust.nodeCerts.certs.spire-db-client.certFile;
      sslKey = config.trust.nodeCerts.certs.spire-db-client.keyFile;
      sslRootCert = "${config.trust.spireDb.tls.caFile}";
    };
    upstream = {
      address = "https://${config.networking.hostName}:8200";
      caCertPath = "/var/lib/trust/tls/root.pem";
      clientCertPath = "/var/lib/trust/tls/node-client.pem";
      clientKeyPath = "/var/lib/trust/tls/node-client.key";
    };
  };

  # --- Declared SPIRE entries (design 14) ----------------------------------
  # Runs on the one node where a site enables it (`mkFleet`'s
  # `spireReconcilerNode`). Under pull deployment it follows the same
  # repository, with the same key and signers.
  trust.spire.reconciler = lib.mkIf config.trust.pull.enable {
    url = lib.mkDefault config.trust.pull.url;
    sshKeyFile = lib.mkDefault config.trust.pull.sshKeyFile;
    knownHostsFile = lib.mkDefault config.trust.pull.knownHostsFile;
    tokenFile = lib.mkDefault config.trust.pull.tokenFile;
    signers.sshKeys = lib.mkDefault config.trust.pull.signers.sshKeys;
    signers.gpgKeyFiles = lib.mkDefault config.trust.pull.signers.gpgKeyFiles;
  };

  # --- Encrypted root (design 4.3) ------------------------------------------
  # The installer creates the volume; `trust-disk enroll` adds the TPM slot.
  trust.diskEncryption.enable = true;

  # --- Transport certificates from the offline CA (design 4.3) --------------
  trust.nodeTls.enable = true;

  # --- Node certificates from OpenBao (design 4.4, 13.5) ----------------
  trust.nodeCerts = {
    enable = true;
    address = "https://${config.networking.hostName}:8200";
    caCertPath = "/var/lib/trust/tls/root.pem";
    clientCertPath = "/var/lib/trust/tls/node-client.pem";
    clientKeyPath = "/var/lib/trust/tls/node-client.key";
    certs.etcd = {
      inherit (config.trust.spireDb.etcdTls) caFile;
      mount = "pki-etcd";
      commonName = config.networking.hostName;
      role = "node-${config.networking.hostName}";
      onRenew = "${config.trust.spireDb.reloadTls}";
      units = [
        "etcd"
        "patroni"
      ];
    };
    certs.db = {
      inherit (config.trust.spireDb.tls) caFile;
      mount = "pki-db";
      commonName = config.networking.hostName;
      role = "node-${config.networking.hostName}";
      onRenew = "${config.trust.spireDb.reloadTls}";
      units = [
        "etcd"
        "patroni"
      ];
    };
    certs.spire-db-client = {
      inherit (config.trust.spireDb.tls) caFile;
      mount = "pki-db";
      commonName = "spire-server";
      role = "spire-db-client";
      onRenew = "systemctl try-restart --no-block spire-server.service";
      units = [ "spire-server" ];
    };
  };

  # --- Pull deployment (design 7.5) ----------------------------------------
  # Used only when a site enables `trust.pull`.
  trust.pull.rollout = {
    peers = nodes;
    etcd = {
      endpoints = map (n: "https://${n}:2379") nodes;
      # interpolated, not `toString`: a pinned path must be a store file of its
      # own, or every commit of the site changes it and redeploys every node
      caFile = lib.mkDefault "${config.trust.spireDb.etcdTls.caFile}";
      certFile = lib.mkDefault (toString etcd.certFile);
      keyFile = lib.mkDefault (toString etcd.keyFile);
    };
    healthCommand = lib.mkDefault (lib.getExe clusterHealth);
  };

  # --- Administration (design 7) -------------------------------------------
  trust.adminAccess = {
    enable = true;
    # No `restart openbao.service`: a restart reseals the node and the TPM lock
    # PCR then blocks re-unsealing until the next reboot.
    operatorCommands = [
      "/run/current-system/sw/bin/systemctl status openbao.service"
    ];
    # The CI runner's source network must be listed in `bastionSources`.
    extraAllowedUsers = [ "deploy" ];
  };

  # Deployment account used by colmena from the CI runner (key supplied by the
  # runner's short-lived credentials, not by humans).
  users.users.deploy = {
    isSystemUser = true;
    group = "deploy";
    extraGroups = [ "trust-sudo" ];
    shell = "/run/current-system/sw/bin/bash";
    openssh.authorizedKeys.keys = [ ];
  };
  # colmena activates the system through sudo.
  security.sudo.extraRules = [
    {
      users = [ "deploy" ];
      commands = [
        {
          command = "ALL";
          options = [ "NOPASSWD" ];
        }
      ];
    }
  ];
  users.groups.deploy = { };
  nix.settings.trusted-users = [ "deploy" ];
}
