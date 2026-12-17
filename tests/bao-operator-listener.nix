# SPDX-License-Identifier: Apache-2.0
#
# Operator listener (design 12.9, assumption A24), pinned against OpenBao
# 2.7.3 as a fast host-side check -- no VM, no KVM.
#
# A second listener requires a client certificate issued by the admin CA only,
# next to the ordinary listener that nodes, SPIRE and CI use. The check proves,
# against a node that is still SEALED, that:
#
#  - the ordinary listener answers without any client certificate;
#  - the operator listener refuses a client without a certificate and one with
#    a valid certificate from the wrong CA (the transport CA);
#  - an admin-CA certificate is accepted, and `init` and the threshold unseal
#    both work through the operator listener.
#
# The client certificate is verified in the TLS handshake, which is why it
# works before unseal (cert auth, a post-unseal layer, is a different thing).
{ pkgs, ... }:
let
  script = pkgs.writeShellScript "bao-operator-listener-check" ''
    set -euo pipefail
    mkdir -p "$out"

    BAO="${pkgs.openbao}/bin/bao"
    CURL="${pkgs.curl}/bin/curl"
    JQ="${pkgs.jq}/bin/jq"
    OPENSSL="${pkgs.openssl}/bin/openssl"

    WORK="$PWD/work"
    mkdir -p "$WORK/data"
    cd "$WORK"
    export HOME="$WORK"

    echo "== two CAs: transport (server cert) and admin (operator client certs) =="
    for ca in transport admin; do
      "$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
        -keyout $ca.key -out $ca.pem -subj "/CN=$ca CA" -days 30 \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign" 2>/dev/null
    done
    "$OPENSSL" req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
      -keyout srv.key -out srv.csr -subj "/CN=node-01" 2>/dev/null
    printf 'subjectAltName=DNS:node-01,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > srv.ext
    "$OPENSSL" x509 -req -in srv.csr -CA transport.pem -CAkey transport.key \
      -CAcreateserial -out srv.pem -days 30 -extfile srv.ext 2>/dev/null
    client() { # name signing-ca
      "$OPENSSL" req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
        -keyout "$1.key" -out "$1.csr" -subj "/CN=$1" 2>/dev/null
      printf 'extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n' > "$1.ext"
      "$OPENSSL" x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" \
        -CAcreateserial -out "$1.pem" -days 30 -extfile "$1.ext" 2>/dev/null
    }
    client alice admin
    client mallory transport

    cat > bao.hcl <<EOT
    storage "raft" { path = "$WORK/data" node_id = "check-node-1" }
    listener "tcp" {
      address = "127.0.0.1:18200"
      tls_cert_file = "$WORK/srv.pem"
      tls_key_file = "$WORK/srv.key"
    }
    listener "tcp" {
      address = "127.0.0.1:18210"
      cluster_address = "127.0.0.1:18211"
      tls_cert_file = "$WORK/srv.pem"
      tls_key_file = "$WORK/srv.key"
      tls_require_and_verify_client_cert = true
      tls_client_ca_file = "$WORK/admin.pem"
    }
    api_addr = "https://127.0.0.1:18200"
    cluster_addr = "https://127.0.0.1:18201"
    EOT
    "$BAO" server -config=bao.hcl >server.log 2>&1 &
    SRV=$!
    trap 'kill $SRV 2>/dev/null || true' EXIT
    up=0
    for _ in $(seq 1 60); do
      "$CURL" -sf --cacert transport.pem https://127.0.0.1:18200/v1/sys/seal-status >/dev/null 2>&1 \
        && { up=1; break; }
      sleep 1
    done
    if [ "$up" != 1 ]; then echo "server failed:"; tail -20 server.log; exit 1; fi

    code() { "$CURL" -s -o /dev/null -w '%{http_code}' --cacert transport.pem "$@" || true; }
    OP=https://127.0.0.1:18210/v1/sys/seal-status

    echo "== sealed: ordinary listener needs no client certificate =="
    [ "$(code https://127.0.0.1:18200/v1/sys/seal-status)" = 200 ]

    echo "== sealed: operator listener rejects missing and wrong-CA certificates =="
    [ "$(code $OP)" = 000 ]
    [ "$(code --cert mallory.pem --key mallory.key $OP)" = 000 ]

    echo "== sealed: admin-CA certificate is accepted =="
    [ "$(code --cert alice.pem --key alice.key $OP)" = 200 ]
    "$CURL" -s --cacert transport.pem --cert alice.pem --key alice.key $OP \
      | "$JQ" -e '.initialized == false and .sealed == true' >/dev/null

    echo "== init and threshold unseal through the operator listener =="
    export BAO_ADDR=https://127.0.0.1:18210 BAO_CACERT="$WORK/transport.pem"
    export BAO_CLIENT_CERT="$WORK/alice.pem" BAO_CLIENT_KEY="$WORK/alice.key"
    "$BAO" operator init -key-shares=3 -key-threshold=2 -format=json > init.json
    for i in 0 1; do
      "$BAO" operator unseal "$("$JQ" -r ".unseal_keys_hex[$i]" init.json)" >/dev/null
    done
    "$CURL" -s --cacert transport.pem --cert alice.pem --key alice.key $OP \
      | "$JQ" -e '.sealed == false' >/dev/null
    # ...and the wrong-CA client still cannot reach it once unsealed.
    [ "$(code --cert mallory.pem --key mallory.key $OP)" = 000 ]

    {
      echo "bao-operator-listener: PASS"
      echo "- sealed: ordinary listener open; operator listener rejects no-cert"
      echo "  and wrong-CA certificates, accepts the admin-CA certificate"
      echo "- init and 2-of-3 unseal work through the operator listener"
    } > "$out/SUMMARY"
  '';
in
pkgs.runCommand "trust-bao-operator-listener" {
  nativeBuildInputs = [
    pkgs.bash
    pkgs.coreutils
    pkgs.gnugrep
  ];
} "${script}"
