# SPDX-License-Identifier: Apache-2.0
#
# End-to-end check of the `trust-ops` Tier 1 CLI against a real OpenBao 2.7.3
# (design 12.2, 12.7, 12.9), host-side -- no VM, no KVM.
#
# Two modes of design 12.9 are driven, the tool and not curl being the client:
#
#  - hardened: an operator listener whose trust pool is the operator's pinned
#    self-signed certificate (as in `bao-operator-listener`, A27); the manifest
#    names it as `operator_url`, so the tool needs a client identity;
#  - baseline: a node with only the ordinary listener and no client
#    certificate at all; `init` and `unseal` work, and the audit log records
#    that no identity was used.
#
# The hardened run covers:
#
#  - `roster validate` accepts the inventory-shaped manifest (no admin CA);
#  - `node seal-status` is refused without a client certificate (by the tool,
#    before the network) and works with one (software identity standing in
#    for the PIV card);
#  - `ceremony init` wraps shares and the root token to the roster's OpenPGP
#    keys, writes per-operator ciphertext artifacts plus a key-free manifest,
#    and a second run refuses (already initialised);
#  - each holder decrypts their own artifact (gpg), the plaintext share is piped
#    to `unseal submit` on stdin, and the node unseals at the threshold;
#  - artifacts and audit logs are owner-only, and a roster name that collides
#    with a reserved artifact is refused before any file is created;
#  - junk and ciphertext on stdin are refused before they reach the network;
#  - the per-ceremony audit logs verify, and contain no share, token or blob.
{ pkgs, ... }:
let
  trust-ops = pkgs.callPackage ../pkgs/trust-ops { };
  script = pkgs.writeShellScript "trust-ops-e2e-check" ''
    set -euo pipefail
    mkdir -p "$out"

    BAO="${pkgs.openbao}/bin/bao"
    GPG="${pkgs.gnupg}/bin/gpg"
    JQ="${pkgs.jq}/bin/jq"
    OPENSSL="${pkgs.openssl}/bin/openssl"
    CURL="${pkgs.curl}/bin/curl"
    TO="${trust-ops}/bin/trust-ops"

    WORK="$PWD/work"
    mkdir -p "$WORK/home" "$WORK/data"
    cd "$WORK"
    export HOME="$WORK/home"

    echo "== PKI: transport CA (server); the operator certificate is self-signed =="
    "$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
      -keyout transport.key -out transport.pem -subj "/CN=transport CA" -days 30 \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign" 2>/dev/null
    "$OPENSSL" req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
      -keyout srv.key -out srv.csr -subj "/CN=node-01" 2>/dev/null
    printf 'subjectAltName=DNS:node-01,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > srv.ext
    "$OPENSSL" x509 -req -in srv.csr -CA transport.pem -CAkey transport.key \
      -CAcreateserial -out srv.pem -days 30 -extfile srv.ext 2>/dev/null
    "$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
      -keyout alice.key -out alice.pem -subj "/CN=alice" -days 30 \
      -addext "basicConstraints=critical,CA:FALSE" \
      -addext "keyUsage=critical,digitalSignature" \
      -addext "extendedKeyUsage=clientAuth" 2>/dev/null
    cp alice.pem pinned.pem   # the listener's whole trust pool

    echo "== three custodians with Curve25519 encryption subkeys =="
    for i in 1 2 3; do
      H="$WORK/op$i"
      mkdir -m700 "$H"
      g() { GNUPGHOME="$H" "$GPG" --batch --yes --pinentry-mode loopback --passphrase "" "$@"; }
      g --quick-generate-key "e2e op $i <op$i@check.invalid>" ed25519 cert never >/dev/null 2>&1
      f=$(g --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}')
      g --quick-add-key "$f" cv25519 encr never >/dev/null 2>&1
      g --armor --export "$f" > "pub$i.asc"
      echo "$f" > "fingerprint$i"
    done

    echo "== inventory-shaped manifest (tier 0 section synthetic) =="
    holders() { # ca-index
      "$JQ" -n --arg obj "5f000$1" '[range(1;9) | {
        name: "t0-\(.)", fingerprint: (1000 + . | tostring | ("0" * (40 - length)) + .),
        public_key_armor: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----",
        piv_object: $obj, card_serial: "T0-\(.)" }]'
    }
    "$JQ" -n \
      --argjson h1 "$(holders 1)" --argjson h2 "$(holders 2)" \
      --rawfile ca transport.pem \
      --rawfile a1 pub1.asc --rawfile a2 pub2.asc --rawfile a3 pub3.asc \
      --arg f1 "$(cat fingerprint1)" --arg f2 "$(cat fingerprint2)" --arg f3 "$(cat fingerprint3)" '
      {root_of_trust:"e2e", site:"e2e", env:"dev", threshold:2,
       operators:[
         {name:"op1",role:"custodian",fingerprint:$f1,public_key_armor:$a1,card_serial:"T1-1"},
         {name:"op2",role:"custodian",fingerprint:$f2,public_key_armor:$a2,card_serial:"T1-2"},
         {name:"op3",role:"custodian",fingerprint:$f3,public_key_armor:$a3,card_serial:"T1-3"}],
       tier0:{cas:[
         {ca:"root",threshold:5,holders:$h1},
         {ca:"transport",threshold:3,passphrase_layer:true,holders:$h2}]},
       nodes:[{name:"node-01",ip:"127.0.0.1",
               api_url:"https://127.0.0.1:18200",operator_url:"https://127.0.0.1:18210"}],
       api_ca_pem:$ca}' > manifest.json
    "$TO" roster validate manifest.json

    echo "== sealed, uninitialised node with the operator listener =="
    cat > bao.hcl <<EOT
    storage "raft" { path = "$WORK/data" node_id = "e2e-node-1" }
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
      tls_client_ca_file = "$WORK/pinned.pem"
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

    ID="--client-cert alice.pem --client-key alice.key"

    echo "== no client certificate is refused; the pinned identity works =="
    if "$TO" node seal-status --manifest manifest.json --node node-01 2>noid.err; then
      echo "FAIL: reached the operator listener without a client certificate"; exit 1
    fi
    grep -q 'requires a client identity' noid.err
    "$TO" node seal-status --manifest manifest.json --node node-01 $ID \
      | grep -q 'initialized=false sealed=true'

    echo "== ceremony init: wrapped shares, encrypted artifacts, key-free manifest =="
    "$TO" ceremony init --manifest manifest.json --node node-01 $ID \
      --audit-dir audit --actor alice --out-dir artifacts | tee init.out
    for i in 1 2 3; do test -s artifacts/op$i.pgp; done
    test -s artifacts/root-token.pgp
    ( cd artifacts && sha256sum -c MANIFEST.sha256 )
    # artifacts are ciphertext only: no 66-hex plaintext share anywhere
    if grep -rqE '^[0-9a-f]{66}$' artifacts; then echo "FAIL: secret material found (grep -rqE ^[0-9a-f]{66} artifacts)"; exit 1; fi
    "$TO" node seal-status --manifest manifest.json --node node-01 $ID \
      | grep -q 'initialized=true sealed=true'

    echo "== a second init refuses =="
    if "$TO" ceremony init --manifest manifest.json --node node-01 $ID \
      --audit-dir audit --actor alice --out-dir artifacts2 2>init2.err; then
      echo "FAIL: re-initialised"; exit 1
    fi
    grep -q 'already initialised' init2.err

    echo "== modes: artifacts and audit logs are owner-only =="
    for f in artifacts/* audit/*.jsonl; do
      test "$(stat -c %a "$f")" = 600 || { echo "FAIL: $f is not 0600"; exit 1; }
    done
    test "$(stat -c %a audit)" = 700 || { echo "FAIL: audit dir is not 0700"; exit 1; }

    echo "== a roster name that collides with a reserved artifact is refused up front =="
    "$JQ" '.operators[0].name = "root-token"' manifest.json > reserved.json
    if "$TO" ceremony init --manifest reserved.json --node node-01 $ID \
      --audit-dir audit --actor alice --out-dir artifacts3 2>res.err; then
      echo "FAIL: reserved name accepted"; exit 1
    fi
    grep -q 'reserved artifact name' res.err
    test -z "$(ls -A artifacts3 2>/dev/null)" || { echo "FAIL: files left behind"; exit 1; }

    echo "== threshold unseal: holder decrypts own artifact, share on stdin =="
    share() { GNUPGHOME="$WORK/op$1" "$GPG" --batch --quiet --pinentry-mode loopback \
      --passphrase "" --decrypt "artifacts/op$1.pgp" 2>/dev/null; }
    SH1=$(share 1)
    [ "''${#SH1}" = 66 ]
    echo "$SH1" | "$TO" unseal submit --manifest manifest.json --node node-01 $ID \
      --audit-dir audit --actor op1 | tee u1.out
    grep -q 'still sealed' u1.out

    echo "== junk and ciphertext on stdin never reach the network =="
    if echo "hunter2" | "$TO" unseal submit --manifest manifest.json --node node-01 $ID \
      --audit-dir audit --actor op2 2>junk.err; then echo "FAIL: junk accepted"; exit 1; fi
    grep -q 'not a plaintext unseal share' junk.err
    if xxd -p artifacts/op2.pgp | tr -d '\n' | "$TO" unseal submit --manifest manifest.json \
      --node node-01 $ID --audit-dir audit --actor op2 2>ct.err; then
      echo "FAIL: ciphertext accepted"; exit 1; fi
    grep -q 'not a plaintext unseal share' ct.err

    SH2=$(share 2)
    echo "$SH2" | "$TO" unseal submit --manifest manifest.json --node node-01 $ID \
      --audit-dir audit --actor op2 | tee u2.out
    grep -q 'unsealed' u2.out
    "$TO" node seal-status --manifest manifest.json --node node-01 $ID \
      | grep -q 'initialized=true sealed=false'

    echo "== audit logs verify and contain no secret =="
    n=0
    for f in audit/*.jsonl; do
      "$TO" audit verify "$f" >/dev/null
      n=$((n + 1))
    done
    [ "$n" -ge 4 ]
    if grep -rqF "$SH1" audit; then echo "FAIL: secret material found (grep -rqF SH1 audit)"; exit 1; fi
    if grep -rqF "$SH2" audit; then echo "FAIL: secret material found (grep -rqF SH2 audit)"; exit 1; fi
    if grep -rqF "$(base64 -w0 artifacts/op1.pgp)" audit; then echo "FAIL: secret material found (grep -rqF (base64 -w0 artifacts/op1.pg)"; exit 1; fi
    grep -q '"action":"unseal_submit"' audit/*.jsonl
    grep -q 'client_cert_sha256' audit/*.jsonl
    # one chained file per ceremony: a tampered line is detected
    f=$(ls audit/*init.jsonl | head -n1)
    sed 's/"outcome":"ok"/"outcome":"fail"/' "$f" > tampered.jsonl
    if "$TO" audit verify tampered.jsonl 2>/dev/null; then
      echo "FAIL: tamper not detected"; exit 1; fi

    echo "== baseline: no operator listener, no client certificate at all =="
    "$JQ" '.nodes = [{name:"node-02",ip:"127.0.0.1",api_url:"https://127.0.0.1:18300"}]' \
      manifest.json > base.json
    "$TO" roster validate base.json
    mkdir data2
    cat > bao2.hcl <<EOT
    storage "raft" { path = "$WORK/data2" node_id = "e2e-node-2" }
    listener "tcp" {
      address = "127.0.0.1:18300"
      tls_cert_file = "$WORK/srv.pem"
      tls_key_file = "$WORK/srv.key"
    }
    api_addr = "https://127.0.0.1:18300"
    cluster_addr = "https://127.0.0.1:18301"
    EOT
    "$BAO" server -config=bao2.hcl >server2.log 2>&1 &
    SRV2=$!
    trap 'kill $SRV $SRV2 2>/dev/null || true' EXIT
    up=0
    for _ in $(seq 1 60); do
      "$CURL" -sf --cacert transport.pem https://127.0.0.1:18300/v1/sys/seal-status >/dev/null 2>&1 \
        && { up=1; break; }
      sleep 1
    done
    if [ "$up" != 1 ]; then echo "server 2 failed:"; tail -20 server2.log; exit 1; fi
    "$TO" node seal-status --manifest base.json --node node-02 \
      | grep -q 'initialized=false sealed=true'
    "$TO" ceremony init --manifest base.json --node node-02 \
      --audit-dir audit-base --actor alice --out-dir artifacts-base >/dev/null
    for i in 1 2 3; do test -s artifacts-base/op$i.pgp; done
    if "$TO" ceremony init --manifest base.json --node node-02 \
      --audit-dir audit-base --actor alice --out-dir artifacts-base2 2>base2.err; then
      echo "FAIL: baseline node re-initialised"; exit 1
    fi
    grep -q 'already initialised' base2.err
    bshare() { GNUPGHOME="$WORK/op$1" "$GPG" --batch --quiet --pinentry-mode loopback \
      --passphrase "" --decrypt "artifacts-base/op$1.pgp" 2>/dev/null; }
    bshare 1 | "$TO" unseal submit --manifest base.json --node node-02 \
      --audit-dir audit-base --actor op1 | grep -q 'still sealed'
    bshare 2 | "$TO" unseal submit --manifest base.json --node node-02 \
      --audit-dir audit-base --actor op2 | grep -q 'unsealed'
    "$TO" node seal-status --manifest base.json --node node-02 \
      | grep -q 'initialized=true sealed=false'
    for f in audit-base/*.jsonl; do "$TO" audit verify "$f" >/dev/null; done
    grep -q '"identity_kind":"none"' audit-base/*.jsonl
    if grep -q 'client_cert_sha256' audit-base/*.jsonl; then echo "FAIL: baseline audit records a client certificate"; exit 1; fi

    {
      echo "trust-ops-e2e: PASS"
      echo "- operator listener (hardening): refused without an identity, works with"
      echo "  a pinned self-signed certificate"
      echo "- baseline: init, re-init refusal and 2-of-3 unseal on the ordinary"
      echo "  listener with no client certificate; audit records identity none"
      echo "- ceremony init: wrapped shares, encrypted artifacts, key-free manifest,"
      echo "  re-init refused, owner-only modes, reserved names refused"
      echo "- unseal submit: holder-decrypted share on stdin unseals at 2-of-3;"
      echo "  junk and ciphertext refused before the network"
      echo "- $n audit logs verify, no secret in them, tampering detected"
    } > "$out/SUMMARY"
  '';
in
pkgs.runCommand "trust-ops-e2e" {
  nativeBuildInputs = [
    pkgs.bash
    pkgs.coreutils
    pkgs.gnugrep
    pkgs.gawk
    pkgs.gnused
    pkgs.xxd
  ];
} "${script}"
