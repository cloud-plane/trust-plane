# SPDX-License-Identifier: Apache-2.0
#
# The node's listener and client certificates from the offline transport CA
# (design 4.3, 4.4). Covered by the `node-tls` VM test.
#
# `trust-tls` makes the keys on the node, so only certificate requests and
# certificates cross to the Tier 0 ceremony and back. The keys are plain files
# (TPM-resident keys are open item 11 in design 10).
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.trust.nodeTls;
  tool = pkgs.writeShellApplication {
    name = "trust-tls";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.diffutils
      pkgs.gnugrep
      pkgs.openssl
    ];
    text = ''
      dir=/var/lib/trust/tls
      host=${lib.escapeShellArg config.networking.hostName}
      die() {
        echo "trust-tls: $*" >&2
        exit 1
      }
      usage() {
        die "usage: trust-tls csr server|client | install [--replace] root|server|client | status"
      }

      # Sets the files and the purpose of a certificate kind.
      kind() {
        case "$1" in
          server) key=$dir/server.key cert=$dir/server.chain.pem purpose=sslserver ;;
          client) key=$dir/node-client.key cert=$dir/node-client.pem purpose=sslclient ;;
          *) usage ;;
        esac
      }

      # The certificate in $1 (leaf first, then intermediates) fits this node.
      check() {
        [ -e $dir/root.pem ] || die "no trust anchor: install root first"
        openssl verify -CAfile $dir/root.pem -untrusted "$1" -purpose "$purpose" "$1" > /dev/null ||
          die "not a $purpose certificate under $dir/root.pem"
        [ "$(openssl x509 -in "$1" -noout -pubkey)" = "$(openssl pkey -in "$key" -pubout)" ] ||
          die "the certificate is not for $key"
        openssl x509 -in "$1" -noout -checkhost "$host" | grep -q ' does match ' ||
          die "the certificate does not name $host"
      }

      [ "$(id -u)" = 0 ] || die "must run as root"
      install -d -m 0755 $dir

      case "''${1:-}" in
        csr)
          [ $# -eq 2 ] || usage
          kind "$2"
          if [ ! -e "$key" ]; then
            (umask 077 && openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$key")
          fi
          openssl req -new -key "$key" -subj "/CN=$host"
          ;;
        install)
          shift
          replace=
          if [ "''${1:-}" = --replace ]; then
            replace=1
            shift
          fi
          [ $# -eq 1 ] || usage
          new=$(mktemp -p $dir .new.XXXXXX)
          trap 'rm -f "$new"' EXIT
          cat > "$new"
          if [ "$1" = root ]; then
            [ "$(grep -c 'BEGIN CERTIFICATE' "$new")" = 1 ] || die "the trust anchor is one certificate"
            openssl x509 -in "$new" -noout -text | grep -q 'CA:TRUE' || die "not a CA certificate"
            openssl verify -check_ss_sig -CAfile "$new" "$new" > /dev/null || die "not self-signed"
            target=$dir/root.pem
            if [ -e $target ] && [ -z "$replace" ] && ! cmp -s "$new" $target; then
              die "another trust anchor is installed; --replace changes what this node trusts"
            fi
          else
            kind "$1"
            [ -e "$key" ] || die "no key: run csr first"
            check "$new"
            target=$cert
          fi
          chmod 0644 "$new"
          mv -f "$new" "$target"
          openssl x509 -in "$target" -noout -subject -enddate -fingerprint -sha256
          ;;
        status)
          failed=0
          for k in server client; do
            kind "$k"
            if [ -e "$cert" ] && (check "$cert") && openssl x509 -in "$cert" -noout -checkend 0 > /dev/null; then
              echo "$k: $(openssl x509 -in "$cert" -noout -enddate)"
            else
              echo "$k: missing or unusable"
              failed=1
            fi
          done
          exit $failed
          ;;
        *) usage ;;
      esac
    '';
  };
in
{
  options.trust.nodeTls.enable = lib.mkEnableOption "the `trust-tls` tool for the node's transport certificates";

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ tool ];
  };
}
