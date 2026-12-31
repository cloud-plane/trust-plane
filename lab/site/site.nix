# SPDX-License-Identifier: Apache-2.0
#
# Every difference between the lab and a production site is in this file (and
# the virtual disk layout in hardware.nix).
{
  config,
  lib,
  pkgs,
  ...
}:
let
  lab = builtins.fromJSON (builtins.readFile ./lab.json);
in
{
  # The libvirt host stands in for the bastion and the CI runner.
  trust.adminAccess = {
    bastionSources = [ "${lab.gateway}/32" ];
    users.alice = {
      role = "admin";
      # FIDO2 when a security key was present at `create`, else a software key.
      sshKeys = [ lab.adminKey ];
    };
  };
  users.users.deploy.openssh.authorizedKeys.keys = [ lab.automationKey ];

  # Manual unseal (design 11 D): custodians unseal with their shares.
  trust.tpmUnseal.enable = false;

  # The datastore CAs, once OpenBao has made them (design 13.5).
  trust.spireDb.tls.caFile = lib.mkIf (builtins.pathExists ./pki/pki-db.pem) ./pki/pki-db.pem;
  trust.spireDb.etcdTls.caFile = lib.mkIf (builtins.pathExists ./pki/pki-etcd.pem) ./pki/pki-etcd.pem;

  # Pull deployment (design 7.5), once `trust-lab pull` has made a forge and a
  # cache on the lab host. A real site uses its forge and its CI for both.
  trust.pull = lib.mkIf (lab ? pull) {
    enable = true;
    inherit (lab.pull) url;
    sshKeyFile = "/var/lib/trust/pull/key";
    knownHostsFile = toString (pkgs.writeText "known_hosts" "${lab.pull.knownHost}\n");
    signers.sshKeys = [ lab.pull.signer ];
    cache = { inherit (lab.pull.cache) url publicKey; };
    pollSeconds = 30;
    rollout = {
      enable = true;
      # short, so that the alert can be watched
      staleAfterSeconds = 900;
    };
  };

  # Declared SPIRE entries (design 14), from the same forge, on one node. The
  # nodes share one datastore, so all three servers then hold them.
  trust.spire.reconciler = lib.mkIf (lab ? pull && config.networking.hostName == "trust-node-01") {
    enable = true;
    inherit (lab.pull) url;
    inherit (config.trust.pull) sshKeyFile knownHostsFile;
    signers.sshKeys = [ lab.pull.signer ];
  };

  # The server of every node can attest the agent below.
  services.spire.server.settings.plugins.NodeAttestor = lib.mkIf (lab ? pull) {
    x509pop.plugin_data.ca_bundle_path = "${./pki/agent-ca.pem}";
  };

  # One node also plays an IAM host, to show a workload receiving the identity
  # that the declaration names. A real agent runs on the host of the workload,
  # not on the trust plane.
  trust.spire.agent = lib.mkIf (lab ? pull && config.networking.hostName == "trust-node-02") {
    enable = true;
    serverAddress = "127.0.0.1";
    trustBundlePath = "${./pki/pki-spire.pem}";
  };
  services.spire.agent.settings.plugins.NodeAttestor = lib.mkIf config.trust.spire.agent.enable {
    x509pop.plugin_data = {
      certificate_path = "$CREDENTIALS_DIRECTORY/cert.pem";
      private_key_path = "$CREDENTIALS_DIRECTORY/key.pem";
    };
  };
  systemd.services.spire-agent = lib.mkIf config.trust.spire.agent.enable {
    # put there by `trust-lab pull`, as a real host gets them when installed
    serviceConfig = {
      LoadCredential = [
        "cert.pem:/var/lib/trust/spire-agent/cert.pem"
        "key.pem:/var/lib/trust/spire-agent/key.pem"
      ];
      # the server may still be starting
      RestartSec = 10;
    };
    unitConfig.StartLimitIntervalSec = 0;
  };

  # The workload: `systemctl start iam-api` fetches its SVID and prints it.
  systemd.services.iam-api = lib.mkIf config.trust.spire.agent.enable {
    description = "Demo workload of the dev lab";
    serviceConfig = {
      Type = "oneshot";
      DynamicUser = true;
      RuntimeDirectory = "iam-api";
      ExecStart = "${lib.getExe' config.services.spire.agent.package "spire-agent"} api fetch x509 -socketPath ${config.services.spire.agent.settings.agent.socket_path} -write %t/iam-api";
    };
  };

  # A real site has DNS. Exactly one address per name.
  networking.hosts = lib.mapAttrs' (name: node: lib.nameValuePair node.address [ name ]) lab.nodes;
}
