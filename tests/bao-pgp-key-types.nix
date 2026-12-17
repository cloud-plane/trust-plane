# SPDX-License-Identifier: Apache-2.0
#
# OpenPGP recipient key types accepted by `init -pgp-keys` (assumption A26),
# pinned against OpenBao 2.7.3 as a fast host-side check -- no VM.
#
# The cards' OpenPGP applet can hold RSA, Curve25519 and NIST P-curves; this
# check proves the server wraps shares to each, that the holder's key opens its
# own artifact into the 66-hex raw share, and that two decrypted shares unseal
# the node. Artifact sizes differ per type (RSA-4096 is the largest), which
# also bounds the PIV object a card must hold for card-staged artifacts.
{ pkgs, ... }:
let
  script = pkgs.writeShellScript "bao-pgp-key-types-check" ''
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
    : > "$out/SIZES"

    port=28200
    for spec in "rsa4096:rsa4096" "ed25519:cv25519" "nistp384:nistp384"; do
      sig=''${spec%%:*}
      enc=''${spec##*:}
      tag=$sig-$enc
      port=$((port + 10))
      H="$WORK/gpg-$tag"
      mkdir -m700 "$H"
      g() { GNUPGHOME="$H" "$GPG" --batch --yes --pinentry-mode loopback --passphrase "" "$@"; }
      g --quick-generate-key "key-types $tag <k@check.invalid>" "$sig" cert never >/dev/null 2>&1
      f=$(g --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}')
      g --quick-add-key "$f" "$enc" encr never >/dev/null 2>&1
      g --armor --export "$f" > "pub-$tag.asc"

      export BAO_ADDR="http://127.0.0.1:$port"
      mkdir "data-$tag"
      cat > "bao-$tag.hcl" <<EOT
    storage "raft" { path = "$WORK/data-$tag" node_id = "n" }
    listener "tcp" { address = "127.0.0.1:$port" tls_disable = "true" }
    api_addr = "$BAO_ADDR"
    cluster_addr = "http://127.0.0.1:$((port + 1))"
    EOT
      "$BAO" server -config="bao-$tag.hcl" >"server-$tag.log" 2>&1 &
      SRV=$!
      up=0
      for _ in $(seq 1 60); do
        "$CURL" -sf "$BAO_ADDR/v1/sys/seal-status" >/dev/null 2>&1 && { up=1; break; }
        sleep 1
      done
      if [ "$up" != 1 ]; then echo "server $tag failed:"; tail -20 "server-$tag.log"; kill $SRV; exit 1; fi

      "$BAO" operator init -key-shares=3 -key-threshold=2 \
        -pgp-keys="pub-$tag.asc,pub-$tag.asc,pub-$tag.asc" -format=json > "init-$tag.json"
      "$JQ" -r '.unseal_keys_b64[0]' "init-$tag.json" | base64 -d > "art-$tag.pgp"
      [ "$(head -c1 "art-$tag.pgp" | od -An -tx1 | tr -d ' \n')" = c1 ]
      echo "$tag: $(wc -c < "art-$tag.pgp") bytes" >> "$out/SIZES"
      for i in 0 1; do
        share=$("$JQ" -r ".unseal_keys_b64[$i]" "init-$tag.json" | base64 -d | g --decrypt 2>/dev/null)
        [ "''${#share}" = 66 ]
        "$BAO" operator unseal "$share" >/dev/null
      done
      "$CURL" -s "$BAO_ADDR/v1/sys/seal-status" | "$JQ" -e '.sealed == false' >/dev/null
      kill $SRV 2>/dev/null || true
      wait $SRV 2>/dev/null || true
    done

    {
      echo "bao-pgp-key-types: PASS"
      echo "- init -pgp-keys wraps to RSA-4096, Curve25519 and NIST P-384 recipients;"
      echo "  each holder opens an own artifact to the 66-hex raw share; 2-of-3 unseals"
      echo "artifact sizes:"
      cat "$out/SIZES"
    } > "$out/SUMMARY"
  '';
in
pkgs.runCommand "trust-bao-pgp-key-types" {
  nativeBuildInputs = [
    pkgs.bash
    pkgs.coreutils
    pkgs.gnugrep
    pkgs.gawk
  ];
} "${script}"
