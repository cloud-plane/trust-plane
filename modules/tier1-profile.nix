# SPDX-License-Identifier: Apache-2.0
#
# Tier 1 (trust plane) node baseline, exported as `nixosModules.tier1`.
#
# Enables and wires every trust-plane service and the deploy account. It sets
# no site data: the consumer supplies `trust.adminAccess.users` and
# `.bastionSources` (and hardware, networking, TLS material) in its own
# modules. Requires the lanzaboote module (added by `lib.mkFleet`).
{ config, lib, ... }:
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
