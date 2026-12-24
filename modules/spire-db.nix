# SPDX-License-Identifier: Apache-2.0
#
# SPIRE datastore: PostgreSQL under Patroni with a 3-member etcd DCS, all
# inside the trust boundary (design 8.4).
#
# Covered by the `spire-db` VM test.
#
# Every connection is mutual TLS with a node certificate, whose CN must be the
# host name: it authenticates replication and pg_rewind. `etcdTls` and `tls`
# keep etcd's CA apart from PostgreSQL's (design 13.5). Patroni's REST API,
# which can restart and switch over members, requires a certificate of etcd's CA:
# the members are the same. etcd and Patroni
# run as their own users, so each gets a private copy of the certificate and
# key when it starts; `reloadTls` refreshes the copies after a renewal. Peer names must
# resolve to the addresses in `nodes` and no others: the firewall admits those
# only, and a second address (an AAAA record) stalls every connection to it.
#
# The `spire` database and role are not created here; the day-0 ceremony
# creates them on the first leader. Clients authenticate with a certificate
# whose CN is `spire-server`, mapped to the role `spire` by pg_ident.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.trust.spireDb;
  hostName = config.networking.hostName;
  names = lib.attrNames cfg.nodes;
  others = lib.filterAttrs (n: _: n != hostName) cfg.nodes;

  # Private copies of the TLS files, owned by the service's user.
  tlsDir = user: "/run/spire-db/${user}";
  install = user: prefix: tls: ''
    install -m 0600 -o ${user} -g ${user} ${toString tls.certFile} ${tlsDir user}/${prefix}cert.pem
    install -m 0600 -o ${user} -g ${user} ${toString tls.keyFile} ${tlsDir user}/${prefix}key.pem
    install -m 0644 ${"${tls.caFile}"} ${tlsDir user}/${prefix}ca.pem
  '';
  # etcd reads its own set; Patroni serves PostgreSQL with one and calls etcd
  # with the other.
  tlsScript =
    user: files:
    pkgs.writeShellScript "spire-db-tls-${user}" ''
      set -eu
      install -d -m 0755 /run/spire-db
      install -d -m 0700 -o ${user} -g ${user} ${tlsDir user}
      ${files}
    '';
  etcdFiles = tlsScript "etcd" (install "etcd" "" cfg.etcdTls);
  patroniFiles = tlsScript "patroni" (
    install "patroni" "" cfg.tls + install "patroni" "etcd-" cfg.etcdTls
  );

  # etcd reads its files on every handshake, PostgreSQL and Patroni on SIGHUP:
  # none needs a restart.
  reloadTls = pkgs.writeShellScript "spire-db-tls-reload" ''
    set -eu
    # A new node gets its certificates one at a time: until all are there,
    # nothing runs that could be reloaded.
    for file in ${
      lib.escapeShellArgs (
        lib.concatMap
          (tls: [
            (toString tls.certFile)
            (toString tls.keyFile)
          ])
          [
            cfg.tls
            cfg.etcdTls
          ]
      )
    }; do
      [ -e "$file" ] || exit 0
    done
    ${etcdFiles}
    ${patroniFiles}
    pidfile=${config.services.patroni.postgresqlDataDir}/postmaster.pid
    if [ -e "$pidfile" ]; then
      kill -HUP "$(head -n 1 "$pidfile")"
    fi
    # Patroni dies of a SIGHUP that arrives before its handler. It listens
    # only after installing it, and reads the new files itself if it starts now.
    if [ -n "$(${pkgs.iproute2}/bin/ss -Hltn src ${cfg.nodes.${hostName}.ip}:8008)" ]; then
      systemctl kill --signal=HUP --kill-whom=main patroni.service
    fi
  '';

  etcdTls = tlsDir "etcd";
  pgTls = tlsDir "patroni";
  socketDir = "/run/patroni-pg";

  # How Patroni connects to another member.
  peerAuth = username: {
    inherit username;
    sslmode = "verify-full";
    sslcert = "${pgTls}/cert.pem";
    sslkey = "${pgTls}/key.pem";
    sslrootcert = "${pgTls}/ca.pem";
  };
in
{
  options.trust.spireDb = {
    enable = lib.mkEnableOption "PostgreSQL/Patroni/etcd for the SPIRE datastore";

    nodes = lib.mkOption {
      type = lib.types.attrsOf (
        lib.types.submodule {
          options.ip = lib.mkOption {
            type = lib.types.str;
            description = "Address Patroni uses to identify the node.";
          };
        }
      );
      default = { };
      description = "The three database nodes (host name -> address).";
    };

    scope = lib.mkOption {
      type = lib.types.str;
      default = "spire";
    };

    postgresqlPackage = lib.mkOption {
      type = lib.types.package;
      default = pkgs.postgresql_17;
    };

    reloadTls = lib.mkOption {
      type = lib.types.path;
      readOnly = true;
      default = reloadTls;
      defaultText = lib.literalMD "a script";
      description = "Run after the files in `tls` are renewed.";
    };

    tls = {
      certFile = lib.mkOption { type = lib.types.path; };
      keyFile = lib.mkOption { type = lib.types.path; };
      caFile = lib.mkOption {
        type = lib.types.path;
        description = "The only CA PostgreSQL and its clients trust.";
      };
    };

    etcdTls =
      lib.genAttrs
        [
          "certFile"
          "keyFile"
          "caFile"
        ]
        (
          file:
          lib.mkOption {
            type = lib.types.path;
            default = cfg.tls.${file};
            defaultText = lib.literalExpression "config.trust.spireDb.tls.${file}";
            description = "Like `tls`, for etcd and its clients.";
          }
        );
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = lib.length names == 3;
        message = "trust.spireDb.nodes must list exactly three nodes.";
      }
      {
        assertion = cfg.nodes ? ${hostName};
        message = "this host (${hostName}) is not in trust.spireDb.nodes.";
      }
      {
        assertion = config.networking.nftables.enable;
        message = "trust.spireDb opens peer ports through networking.firewall.extraInputRules, which needs nftables.";
      }
    ];

    # Peers only: etcd client/peer, Patroni REST, PostgreSQL. SPIRE servers
    # connect to PostgreSQL from the Tier 1 nodes, which are the peers.
    networking.firewall.extraInputRules = lib.mkIf (others != { }) ''
      ip saddr { ${
        lib.concatStringsSep ", " (lib.mapAttrsToList (_: n: n.ip) others)
      } } tcp dport { 2379, 2380, 5432, 8008 } accept
    '';

    services.etcd = {
      enable = true;
      name = hostName;
      listenClientUrls = [ "https://0.0.0.0:2379" ];
      advertiseClientUrls = [ "https://${hostName}:2379" ];
      listenPeerUrls = [ "https://0.0.0.0:2380" ];
      initialAdvertisePeerUrls = [ "https://${hostName}:2380" ];
      initialCluster = map (n: "${n}=https://${n}:2380") names;
      certFile = "${etcdTls}/cert.pem";
      keyFile = "${etcdTls}/key.pem";
      trustedCaFile = "${etcdTls}/ca.pem";
      peerCertFile = "${etcdTls}/cert.pem";
      peerKeyFile = "${etcdTls}/key.pem";
      peerTrustedCaFile = "${etcdTls}/ca.pem";
      clientCertAuth = true;
      peerClientCertAuth = true;
    };

    services.patroni = {
      enable = true;
      inherit (cfg) scope postgresqlPackage;
      name = hostName;
      nodeIp = cfg.nodes.${hostName}.ip;
      otherNodesIps = lib.mapAttrsToList (_: n: n.ip) others;
      settings = {
        # pg_rewind needs checksums to bring a failed primary back.
        bootstrap.initdb = [ "data-checksums" ];
        bootstrap.dcs = {
          ttl = 30;
          loop_wait = 10;
          retry_timeout = 10;
          # Failover must not lose acknowledged writes (design 8.4).
          synchronous_mode = true;
          synchronous_mode_strict = true;
          maximum_lag_on_failover = 1048576;
        };
        restapi = {
          # By name, so that members can verify the certificate.
          connect_address = lib.mkForce "${hostName}:8008";
          certfile = "${pgTls}/etcd-cert.pem";
          keyfile = "${pgTls}/etcd-key.pem";
          cafile = "${pgTls}/etcd-ca.pem";
          verify_client = "required";
        };
        # What patronictl and the members present to each other's REST API.
        ctl = {
          cacert = "${pgTls}/etcd-ca.pem";
          certfile = "${pgTls}/etcd-cert.pem";
          keyfile = "${pgTls}/etcd-key.pem";
        };
        etcd3 = {
          hosts = lib.concatMapStringsSep "," (n: "${n}:2379") names;
          protocol = "https";
          cacert = "${pgTls}/etcd-ca.pem";
          cert = "${pgTls}/etcd-cert.pem";
          key = "${pgTls}/etcd-key.pem";
        };
        postgresql = {
          # All addresses: SPIRE on this node reaches it by host name, which
          # resolves to loopback. The firewall keeps others out.
          listen = lib.mkForce "*:5432";
          # By name, so that peers can verify the certificate.
          connect_address = lib.mkForce "${hostName}:5432";
          # Patroni's own connections: the certificate names the host, not
          # localhost, so they go through the socket.
          use_unix_socket = true;
          use_unix_socket_repl = true;
          # Do not wait for a spread checkpoint when cloning the leader.
          basebackup.checkpoint = "fast";
          use_pg_rewind = true;
          use_slots = true;
          authentication = {
            # Local only, by peer authentication.
            superuser.username = "postgres";
            replication = peerAuth "replicator";
            rewind = peerAuth "rewinder";
          };
          parameters = {
            unix_socket_directories = socketDir;
            wal_level = "replica";
            ssl = "on";
            ssl_cert_file = "${pgTls}/cert.pem";
            ssl_key_file = "${pgTls}/key.pem";
            ssl_ca_file = "${pgTls}/ca.pem";
          };
          # Certificates over the network, no passwords.
          pg_hba = [
            "local all postgres peer map=patroni"
            "local replication replicator peer map=patroni"
            "hostssl replication replicator all cert map=replicator"
            "hostssl postgres rewinder all cert map=rewinder"
            "hostssl spire spire all cert map=spire"
          ];
          pg_ident = [
            "patroni patroni postgres"
            "patroni patroni replicator"
            "spire spire-server spire"
          ]
          ++ lib.concatMap (n: [
            "replicator ${n} replicator"
            "rewinder ${n} rewinder"
          ]) names;
        };
      };
    };

    systemd.services.etcd.serviceConfig.ExecStartPre = "+${etcdFiles}";
    systemd.services.patroni = {
      after = [ "etcd.service" ];
      serviceConfig = {
        ExecStartPre = "+${patroniFiles}";
        RuntimeDirectory = "patroni-pg";
      };
      unitConfig.StartLimitIntervalSec = 0;
    };
  };
}
