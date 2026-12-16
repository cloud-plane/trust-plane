# SPDX-License-Identifier: Apache-2.0
#
# Wrapped-init bootstrap protocol (design 12.7), pinned against OpenBao
# 2.7.3 as a fast host-side check -- no VM, no KVM; the CI lint job builds
# it (building a check runs it).
#
# Test PGP keys stand in for the roster's operator keys (design 12.5
# inventory shape), the way an enrolment rehearsal does before a real
# ceremony:
#
#  - init with -pgp-keys (roster order) and -root-token-pgp-key returns
#    shares and root token only as PGP ciphertext, and the JSON response
#    carries no fingerprint echo (re-probed 2026-12; design 12.7) -- the
#    binding is roster order plus per-holder decryption, pinned here as a
#    3x3 matrix: artifact j opens with operator j's key and no other;
#  - the ceremony master writes out the per-operator encrypted artifacts
#    and a key-free sha256 manifest (design 12.3);
#  - the decrypted root token authenticates with root capability;
#  - the decrypted shares (66 hex chars) unseal the node at threshold 2
#    of 3 with raw content, and the recovery-key fields stay empty under
#    a Shamir seal.
#
# Module-level shape (listeners, TPM path) is covered by the VM tests
# (manual-unseal, bao-cluster); this check pins the protocol itself.
{ pkgs, ... }:
let
  script = pkgs.writeShellScript "bao-init-pgp-check" ''
    set -euo pipefail
    mkdir -p "$out"

    BAO="${pkgs.openbao}/bin/bao"
    GPG="${pkgs.gnupg}/bin/gpg"
    CURL="${pkgs.curl}/bin/curl"
    JQ="${pkgs.jq}/bin/jq"

    WORK="$PWD/work"
    mkdir -p "$WORK/home"
    cd "$WORK"
    export HOME="$WORK/home"
    export BAO_ADDR="http://127.0.0.1:38200"

    echo "== test operator keys (encryption-subkey shape, isolated homes) =="
    for i in 1 2 3; do
      H="$WORK/op$i"
      mkdir -p "$H"
      chmod 700 "$H"
      GNUPGHOME="$H" "$GPG" --batch --yes --pinentry-mode loopback --passphrase "" \
        --quick-generate-key "Bootstrap Check Op $i <op$i@check.invalid>" rsa2048 cert never \
        >/dev/null 2>&1
      f=$(GNUPGHOME="$H" "$GPG" --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}')
      # A bare cert primary has no encryption capability; the roster keys
      # are encryption SUBKEY pubs (design 12.5), so mirror that shape.
      GNUPGHOME="$H" "$GPG" --batch --yes --pinentry-mode loopback --passphrase "" \
        --quick-add-key "$f" rsa2048 encr never >/dev/null 2>&1
      GNUPGHOME="$H" "$GPG" --batch --armor --export "$f" > "$WORK/pub$i.asc"
      echo "op$i: $f"
    done

    echo "== inventory-shaped roster (design 12.5) =="
    "$JQ" -n --argjson threshold 2 \
      --arg g1 "$(GNUPGHOME="$WORK/op1" "$GPG" --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}')" \
      --arg g2 "$(GNUPGHOME="$WORK/op2" "$GPG" --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}')" \
      --arg g3 "$(GNUPGHOME="$WORK/op3" "$GPG" --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}')" \
      --rawfile a1 "$WORK/pub1.asc" --rawfile a2 "$WORK/pub2.asc" --rawfile a3 "$WORK/pub3.asc" \
      '{root:"check-root", site:"check", threshold:$threshold,
        operators:[{name:"check-op-1",role:"check",fingerprint:$g1,public_key_armor:$a1},
                   {name:"check-op-2",role:"check",fingerprint:$g2,public_key_armor:$a2},
                   {name:"check-op-3",role:"check",fingerprint:$g3,public_key_armor:$a3}],
        nodes:[{name:"node1",ip:"127.0.0.1"}],
        targets:{health:"http://127.0.0.1:38200/v1/sys/health"}}' > roster.json
    "$JQ" -e '(.operators | length) == 3 and .threshold == 2' roster.json

    echo "== single-node raft server =="
    mkdir -p data
    cat > bao.hcl <<EOF
    storage "raft" { path = "$WORK/data" node_id = "check-node-1" }
    listener "tcp" { address = "127.0.0.1:38200" tls_disable = "true" }
    api_addr = "http://127.0.0.1:38200"
    cluster_addr = "http://127.0.0.1:38201"
    EOF
    "$BAO" server -config=bao.hcl >server.log 2>&1 &
    SRV=$!
    trap 'kill $SRV 2>/dev/null || true' EXIT
    up=0
    for _ in $(seq 1 60); do
      "$CURL" -sf "$BAO_ADDR/v1/sys/seal-status" >/dev/null 2>&1 && { up=1; break; }
      sleep 1
    done
    if [ "$up" != 1 ]; then echo "server failed:"; tail -20 server.log; exit 1; fi

    echo "== wrapped init (roster order) =="
    "$BAO" operator init -key-shares=3 -key-threshold=2 \
      -pgp-keys="$WORK/pub1.asc,$WORK/pub2.asc,$WORK/pub3.asc" \
      -root-token-pgp-key="$WORK/pub1.asc" -format=json > init.json
    # Shares only as PGP ciphertext: PKESK old-format header byte 0xc1,
    # length recipient-key dependent (never the 66-hex plaintext shape).
    "$JQ" -e '(.unseal_keys_hex | length) == 3' init.json
    "$JQ" -e '[.unseal_keys_hex[] | startswith("c1") and (length > 200)] | all' init.json
    # The base64 field carries the SAME ciphertext, not a plaintext copy.
    b64first=$("$JQ" -r '.unseal_keys_b64[0]' init.json | base64 -d | od -An -tx1 -N1 | tr -d ' \n')
    [ "$b64first" = "c1" ]
    # Empty under a Shamir seal (design 12.7).
    "$JQ" -e '.recovery_keys_hex == null and .recovery_keys_shares == 0' init.json
    # Wrapped root token arrives base64-encoded (plaintext tokens are 26 chars).
    "$JQ" -e '.root_token | length > 100' init.json
    # No fingerprint echo on init (design 12.7, re-probed): binding is
    # order + enrolment decryption, below. If a future OpenBao adds the
    # echo, this assertion fails and design 12.7 gets updated deliberately.
    "$JQ" -e 'has("pgp_fingerprints") | not' init.json

    echo "== write out the ENCRYPTED artifacts (design 12.3) =="
    mkdir -p artifacts
    for i in 1 2 3; do
      "$JQ" -r ".unseal_keys_b64[$((i - 1))]" init.json | base64 -d > "artifacts/check-op-$i.pgp"
      test -s "artifacts/check-op-$i.pgp"
      first=$(head -c1 "artifacts/check-op-$i.pgp" | od -An -tx1 | tr -d ' \n')
      [ "$first" = "c1" ]
    done
    "$JQ" -r '.root_token' init.json | base64 -d > artifacts/root-token.pgp
    test -s artifacts/root-token.pgp
    ( cd artifacts && sha256sum ./*.pgp > MANIFEST.sha256 )
    wc -l artifacts/MANIFEST.sha256

    echo "== binding matrix: artifact j opens with op j's key only =="
    ok=0
    for i in 1 2 3; do
      for j in 1 2 3; do
        if GNUPGHOME="$WORK/op$i" "$GPG" --batch --quiet --yes --pinentry-mode loopback \
             --passphrase "" --decrypt "artifacts/check-op-$j.pgp" >/dev/null 2>&1; then
          r=1
        else
          r=0
        fi
        if [ "$i" = "$j" ]; then
          [ "$r" = 1 ] || { echo "FAIL: op$i cannot open its own artifact"; exit 1; }
        else
          [ "$r" = 0 ] || { echo "FAIL: op$i opened artifact $j (leak)"; exit 1; }
        fi
        ok=$((ok + 1))
      done
    done
    [ "$ok" = 9 ]
    echo "binding matrix: 9/9"

    echo "== operators decrypt their shares; threshold unseal =="
    for i in 2 3; do
      GNUPGHOME="$WORK/op$i" "$GPG" --batch --quiet --yes --pinentry-mode loopback \
        --passphrase "" --decrypt "artifacts/check-op-$i.pgp" > "share$i.txt"
      grep -qE '^[0-9a-f]{60,70}$' "share$i.txt"
    done
    "$CURL" -s "$BAO_ADDR/v1/sys/unseal" -X PUT \
      -d "{\"key\":\"$(cat share2.txt)\"}" | "$JQ" -e '.progress == 1 and .sealed == true'
    "$CURL" -s "$BAO_ADDR/v1/sys/unseal" -X PUT \
      -d "{\"key\":\"$(cat share3.txt)\"}" | "$JQ" -e '.sealed == false'
    "$CURL" -s "$BAO_ADDR/v1/sys/seal-status" \
      | "$JQ" -e '.initialized == true and .sealed == false'

    echo "== root token: decrypt with op1, verify root capability =="
    # After unseal: a sealed server refuses authenticated calls.
    TOK=$(GNUPGHOME="$WORK/op1" "$GPG" --batch --quiet --yes --pinentry-mode loopback \
      --passphrase "" --decrypt artifacts/root-token.pgp 2>/dev/null)
    test -n "$TOK"
    "$CURL" -s -H "X-Vault-Token: $TOK" "$BAO_ADDR/v1/auth/token/lookup-self" \
      | "$JQ" -e '.data.display_name == "root"'

    echo "== summary =="
    {
      echo "bao-init-pgp: PASS"
      echo "- wrapped init: 3 PKESK shares + wrapped root token, no plaintext,"
      echo "  no fingerprint echo (roster-order binding, design 12.7)"
      echo "- encrypted artifacts written out with key-free sha256 manifest"
      echo "- binding matrix 9/9 (artifact j opens with operator j only)"
      echo "- root token decrypts (op1) and authenticates as root"
      echo "- threshold unseal 2-of-3 with raw share content: sealed=false"
    } > "$out/SUMMARY"
    cp roster.json "$out/roster.json"
    cp artifacts/MANIFEST.sha256 "$out/MANIFEST.sha256"
  '';
in
pkgs.runCommand "trust-bao-init-pgp" {
  nativeBuildInputs = [
    pkgs.bash
    pkgs.coreutils
    pkgs.gnugrep
    pkgs.gawk
  ];
} "${script}"
