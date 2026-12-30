# SPDX-License-Identifier: Apache-2.0
#
# Short-lived node certificates from OpenBao (design 4.4): etcd, PostgreSQL and
# SPIRE's database client. Covered by the `spire-db` VM test.
#
# The key is generated on the node and only its request goes to OpenBao. It is
# stored sealed to the TPM (`pcrs`) and unsealed into /run/certs at boot
# without calling OpenBao, so a node can reboot while OpenBao is down. A timer
# renews a certificate once less than `renewBelowPercent` of its life is left,
# which is therefore the shortest outage a node rides out.
#
# The TPM protects the sealed key at rest only: root on a running node can read
# the unsealed one, and can ask for a new one with the node certificate.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.trust.nodeCerts;
  stateDir = "/var/lib/trust/certs";
  runDir = "/run/certs";
  pcrs = lib.concatMapStringsSep "+" toString cfg.pcrs;

  certCalls =
    fn:
    lib.concatStrings (
      lib.mapAttrsToList (
        name: c:
        "${fn} ${
          lib.escapeShellArgs [
            name
            c.commonName
            c.role
            (toString (pkgs.writeShellScript "trust-node-cert-${name}-renewed" c.onRenew))
            c.mount
          ]
        }\n"
      ) cfg.certs
    );

  caCalls =
    fn:
    lib.concatStrings (
      lib.mapAttrsToList (
        name: c:
        lib.optionalString (c.caFile != null)
          "${fn} ${
            lib.escapeShellArgs [
              name
              "${c.caFile}"
            ]
          }\n"
      ) cfg.certs
    );

  tool = pkgs.writeShellApplication {
    name = "trust-node-certs";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.util-linux
      pkgs.openbao
      pkgs.openssl
      pkgs.jq
      config.systemd.package
    ];
    text = ''
      umask 077
      # The timer and an operator may run this at once.
      exec 9> /run/trust-certs.lock
      flock 9
      install -d -m 0700 ${stateDir}
      install -d -m 0755 ${runDir}

      # Atomic replacement: consumers may read at any moment.
      put() {
        install -m "$1" "$2" "$3.new"
        mv -f "$3.new" "$3"
      }

      restore_one() {
        local name=$1 sealed=${stateDir}/$1.key.cred
        [ -e "$sealed" ] || return 0
        if ! systemd-creds decrypt --name="$name.key" "$sealed" "$work/$name.key"; then
          echo "$name: the TPM does not release the key in this boot state" >&2
          failed=1
          return 0
        fi
        put 0600 "$work/$name.key" ${runDir}/"$name.key"
        put 0644 ${stateDir}/"$name.pem" ${runDir}/"$name.pem"
      }

      # Succeeds while the certificate in use has enough life left.
      fresh() {
        local cert=${runDir}/$1.pem start end percent
        [ -e "$cert" ] && [ -e ${runDir}/"$1.key" ] || return 1
        start=$(date -d "$(openssl x509 -in "$cert" -noout -startdate | cut -d= -f2)" +%s)
        end=$(date -d "$(openssl x509 -in "$cert" -noout -enddate | cut -d= -f2)" +%s)
        percent=''${TRUST_CERT_RENEW_PERCENT:-${toString cfg.renewBelowPercent}}
        [ $(((end - $(date +%s)) * 100)) -ge $(((end - start) * percent)) ]
      }

      # Sets `due` if renew_one would request this certificate.
      check_due() {
        fresh "$1" || due=1
      }

      renew_one() {
        local name=$1 cn=$2 role=$3 hook=$4 mount=$5
        if fresh "$name"; then
          return 0
        fi
        openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
          -keyout "$work/$name.key" -out "$work/$name.csr" \
          -subj "/CN=$cn" -addext "subjectAltName=DNS:$cn" 2>/dev/null
        if ! bao write -format=json "$mount"/sign/"$role" \
          csr=@"$work/$name.csr" common_name="$cn" > "$work/$name.json"; then
          echo "$name: not renewed, keeping the current certificate" >&2
          failed=1
          return 0
        fi
        jq -r '.data.certificate, (.data.ca_chain // [.data.issuing_ca])[]' \
          "$work/$name.json" > "$work/$name.pem"
        systemd-creds encrypt --with-key=tpm2 --tpm2-pcrs=${pcrs} --name="$name.key" \
          "$work/$name.key" "$work/$name.cred"
        put 0600 "$work/$name.cred" ${stateDir}/"$name.key.cred"
        put 0644 "$work/$name.pem" ${stateDir}/"$name.pem"
        put 0600 "$work/$name.key" ${runDir}/"$name.key"
        put 0644 "$work/$name.pem" ${runDir}/"$name.pem"
        echo "$name: new certificate for $cn"
        "$hook" || failed=1
      }

      # A CA bundle holds, while the CA is being replaced, two certificates:
      # the first signs (design 13.5). `openssl x509` reads the first one.
      # unused when no certificate names its CA
      # shellcheck disable=SC2329
      check_one() {
        local name=$1
        openssl x509 -in "$2" -out "$work/ca"
        if openssl verify -CAfile "$work/ca" ${runDir}/"$name.pem" > /dev/null 2>&1; then
          echo "$name: issued by the signing CA"
        else
          echo "$name: not issued by the signing CA of $2" >&2
          failed=1
        fi
      }

      # unused when no certificate names its CA
      # shellcheck disable=SC2329
      expiry_one() {
        local name=$1 days=''${TRUST_CA_WARN_DAYS:-60}
        # not pinned yet: nothing to warn about
        [ -e "$2" ] || return 0
        if ! openssl x509 -in "$2" -noout -checkend $((days * 86400)) > /dev/null; then
          echo "$name: its CA ends within $days days ($(openssl x509 -in "$2" -noout -enddate))" >&2
          failed=1
        fi
      }

      # Plaintext keys only ever exist on a tmpfs.
      work=$(mktemp -d -p /run trust-certs.XXXXXX)
      trap 'rm -rf "$work"' EXIT
      failed=0

      case "''${1:-}" in
        restore)
      ${certCalls "restore_one"}
          ;;
        renew)
          # No login unless something is due: with OpenBao sealed, the run
          # after a boot would otherwise fail with nothing to do.
          due=0
      ${certCalls "check_due"}
          [ "$due" -eq 1 ] || exit 0
          export BAO_ADDR=${lib.escapeShellArg cfg.address}
          export BAO_CACERT=${lib.escapeShellArg cfg.caCertPath}
          export BAO_CLIENT_CERT=${lib.escapeShellArg cfg.clientCertPath}
          export BAO_CLIENT_KEY=${lib.escapeShellArg cfg.clientKeyPath}
          BAO_TOKEN=$(bao login -method=cert -token-only name=${lib.escapeShellArg cfg.authRole})
          export BAO_TOKEN
      ${certCalls "renew_one"}
          ;;
        check)
      ${caCalls "check_one"}
          ;;
        expiry)
      ${caCalls "expiry_one"}
          ;;
        *)
          echo "usage: trust-node-certs restore|renew|check|expiry" >&2
          exit 2
          ;;
      esac
      exit "$failed"
    '';
  };

  consumers = lib.unique (lib.concatMap (c: c.units) (lib.attrValues cfg.certs));
in
{
  options.trust.nodeCerts = {
    enable = lib.mkEnableOption "node certificates issued by OpenBao, keys sealed to the TPM";

    address = lib.mkOption {
      type = lib.types.str;
      example = "https://trust-node-01:8200";
    };
    caCertPath = lib.mkOption { type = lib.types.str; };
    clientCertPath = lib.mkOption {
      type = lib.types.str;
      description = "Node certificate used to authenticate to OpenBao.";
    };
    clientKeyPath = lib.mkOption { type = lib.types.str; };
    authRole = lib.mkOption {
      type = lib.types.str;
      default = "node-${config.networking.hostName}";
      defaultText = lib.literalExpression ''"node-''${config.networking.hostName}"'';
    };
    pcrs = lib.mkOption {
      type = lib.types.listOf lib.types.int;
      default = [ 7 ];
    };
    renewBelowPercent = lib.mkOption {
      type = lib.types.ints.between 1 99;
      default = 33;
    };
    interval = lib.mkOption {
      type = lib.types.str;
      default = "1h";
      description = "Time between renewal checks.";
    };

    certs = lib.mkOption {
      default = { };
      type = lib.types.attrsOf (
        lib.types.submodule (
          { name, ... }:
          {
            options = {
              commonName = lib.mkOption { type = lib.types.str; };
              role = lib.mkOption {
                type = lib.types.str;
                description = "PKI role that signs the request.";
              };
              mount = lib.mkOption {
                type = lib.types.str;
                description = "PKI mount of the role.";
              };
              caFile = lib.mkOption {
                type = lib.types.nullOr lib.types.path;
                default = null;
                description = ''
                  The CA bundle that verifiers of this certificate trust, for
                  `trust-node-certs check` and `expiry`.
                '';
              };
              onRenew = lib.mkOption {
                type = lib.types.lines;
                default = "";
                description = "Shell commands run after a new certificate is in place.";
              };
              units = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [ ];
                description = "Services that read this certificate; they start after the restore.";
              };
              certFile = lib.mkOption {
                type = lib.types.str;
                readOnly = true;
                default = "${runDir}/${name}.pem";
              };
              keyFile = lib.mkOption {
                type = lib.types.str;
                readOnly = true;
                default = "${runDir}/${name}.key";
              };
            };
          }
        )
      );
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ tool ];

    systemd.services = lib.mkMerge [
      {
        trust-certs-restore = {
          description = "Unseal the node certificate keys";
          wantedBy = [ "multi-user.target" ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = "${lib.getExe tool} restore";
          };
        };
        # A failed run is the alert: the current certificates keep working.
        trust-certs-renew = {
          description = "Renew the node certificates from OpenBao";
          wants = [ "network-online.target" ];
          after = [
            "network-online.target"
            "trust-certs-restore.service"
          ];
          serviceConfig = {
            Type = "oneshot";
            ExecStart = "${lib.getExe tool} renew";
          };
        };
      }
      {
        # A failed run is the warning: a CA is replaced by hand (design 13.5).
        trust-ca-expiry = {
          description = "Warn before a datastore CA ends";
          serviceConfig = {
            Type = "oneshot";
            ExecStart = "${lib.getExe tool} expiry";
          };
        };
      }
      (lib.listToAttrs (
        map (
          unit:
          lib.nameValuePair unit {
            wants = [ "trust-certs-restore.service" ];
            after = [ "trust-certs-restore.service" ];
          }
        ) consumers
      ))
    ];

    systemd.timers.trust-ca-expiry = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "5min";
        OnUnitActiveSec = "1d";
      };
    };

    systemd.timers.trust-certs-renew = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "30s";
        OnUnitInactiveSec = cfg.interval;
        RandomizedDelaySec = "30s";
      };
    };
  };
}
