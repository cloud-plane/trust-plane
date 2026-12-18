# SPDX-License-Identifier: Apache-2.0
#
# Interop check of `trust-ops-tier0 ca init` (design 4.1, 12.7), host-side --
# no VM, no KVM.
#
# The Rust functional tests (crates/tier0/tests/ca_init.rs, ca_sign.rs) check
# the tool against itself and against its own parsers. This check reads the
# artifacts with independent tools: `openssl` parses and verifies the root
# certificate, the transport CSR, and the whole chain `ca sign` produces (root
# -> transport CA -> node certificate, with the profile's extensions), and
# `gpg` lists the packets of a wrapped share (one recipient: the holder's
# encryption subkey) and decrypts it to the share header. The binary is built with the software card simulator, which the
# shipped one never is; it runs with `--degraded`, as a build sandbox is not a
# ceremony host.
{ pkgs, ... }:
let
  tier0 =
    (pkgs.callPackage ../pkgs/trust-ops {
      crate = "trust-ops-tier0";
      simulate = true;
    }).overrideAttrs
      { doCheck = false; };
in
pkgs.runCommand "trust-ops-tier0-ca"
  {
    nativeBuildInputs = [
      tier0
      pkgs.gnupg
      pkgs.openssl
      pkgs.jq
    ];
  }
  ''
    set -euo pipefail
    export HOME=$TMPDIR GNUPGHOME=$TMPDIR/gpg
    # The build is the simulator's, and the sandbox is no ceremony host: the
    # simulator's own hook lets it run the root with --degraded, which every
    # other build refuses (the root counts as prod).
    export TRUST_OPS_SIMULATED_ROOT_OK=1
    mkdir -m 700 "$GNUPGHOME"
    gpg_opts=(--batch --no-tty --pinentry-mode loopback --passphrase "")

    # Five holders; Curve25519 and P-384 subkeys alternate.
    n=5
    : > custodians.ndjson
    for i in $(seq 1 $n); do
      alg=cv25519; [ $((i % 2)) -eq 0 ] && alg=nistp384
      gpg "''${gpg_opts[@]}" --quick-generate-key "t0-$i <t0-$i@example.test>" ed25519 cert 0
      fpr=$(gpg --with-colons --list-keys "t0-$i@example.test" | awk -F: '/^fpr/{print $10; exit}')
      gpg "''${gpg_opts[@]}" --quick-add-key "$fpr" "$alg" encr 0
      gpg --armor --export "$fpr" > "pub-$i.asc"
      jq -n --arg name "t0-$i" --arg fpr "$fpr" --rawfile pub "pub-$i.asc" --arg serial "T0-$i" \
        '{name:$name, fingerprint:$fpr, public_key_armor:$pub, card_serial:$serial}' \
        >> custodians.ndjson
      mkdir -p "cards/T0-$i"
      # what a card reports without a PIN, against the root's card policy
      echo on > "cards/T0-$i/touch"
      echo 3 > "cards/T0-$i/pinretry"
    done
    # no object is named: the roster derives it from the CA
    holders() {
      jq -n --argjson n $n '[range(1; $n+1) | {name: "t0-\(.)"}]'
    }
    jq -n --slurpfile c custodians.ndjson \
      --argjson r "$(holders)" --argjson t "$(holders)" '{
        root_of_trust: "example",
        custodians: $c,
        root: {threshold: 3, holders: $r, card_policy: {touch: "on", min_pin_retries: 3}},
        envs: {dev: {transport: {threshold: 3, holders: $t}}}
      }' > tier0.json
    echo '{"version":1,"env":"dev","site":"loc","operators":[{"name":"op1","fingerprint":"0000000000000000000000000000000000002001","card_serial":"T1-1"}]}' > export.json
    pin=$(sha256sum tier0.json | cut -d' ' -f1)

    init() {
      trust-ops-tier0 ca init --ca "$1" --env dev --manifest tier0.json \
        --tier1-operators export.json --manifest-sha256 "$pin" --degraded \
        --audit-dir audit --actor ci --out out --cards cards
    }
    init root
    init transport

    # openssl: the root is a self-signed CA with the profile's extensions.
    root=out/root/root.crt.pem
    openssl verify -CAfile "$root" "$root"
    text=$(openssl x509 -in "$root" -noout -text)
    echo "$text" | grep -q 'Signature Algorithm: ecdsa-with-SHA384'
    echo "$text" | grep -q 'CA:TRUE, pathlen:1'
    echo "$text" | grep -q 'Certificate Sign, CRL Sign'
    echo "$text" | grep -q 'Public-Key: (384 bit)'
    echo "$text" | grep -q 'Subject: CN *= *example Root CA'

    # openssl: the transport CSR proves possession of its key.
    csr=out/dev-transport/ca.csr.pem
    openssl req -in "$csr" -verify -noout 2>&1 | grep -q 'verify OK'
    openssl req -in "$csr" -noout -subject | grep -q 'example dev-transport CA'

    # `ca sign`: the root signs the transport CA, the transport CA signs a node.
    for i in $(seq 1 $n); do
      gpg --armor --export-secret-keys "t0-$i@example.test" > "cards/T0-$i/openpgp.key"
      echo "" > "cards/T0-$i/pin"
    done
    sign() { # ca, record, ca-cert, csr, ticket
      trust-ops-tier0 ca sign --ca "$1" --env dev --manifest tier0.json \
        --tier1-operators export.json --manifest-sha256 "$pin" --degraded \
        --audit-dir audit --actor ci --record "$2" --ca-cert "$3" --csr "$4" \
        --ticket "$5" --out issued --cards cards
    }
    ticket() { # id ca profile cn san-json ttl csr
      jq -n --arg id "$1" --arg ca "$2" --arg profile "$3" --arg cn "$4" \
        --argjson san "$5" --argjson ttl "$6" --arg h "$(sha256sum "$7" | cut -d' ' -f1)" \
        '{id:$id, ca:$ca, env:"dev", csr_sha256:$h, profile:$profile,
          subject_cn:$cn, san:$san, ttl_days:$ttl}' > "$1.ticket.json"
    }
    ticket transport-ca root sub-ca "example dev-transport CA" '[]' 365 "$csr"
    sign root out/root/ca-record.json "$root" "$csr" transport-ca.ticket.json

    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
      -subj "/CN=bao-1" -keyout node.key -out node.csr
    ticket node-bao-1 dev-transport node bao-1 '["bao-1.example.test","10.0.0.1"]' 90 node.csr
    sign transport out/dev-transport/ca-record.json issued/transport-ca.crt.pem \
      node.csr node-bao-1.ticket.json

    openssl verify -CAfile "$root" issued/transport-ca.crt.pem
    openssl verify -CAfile "$root" -untrusted issued/transport-ca.crt.pem issued/node-bao-1.crt.pem
    # The requester's key is the certificate's key.
    [ "$(openssl req -in node.csr -noout -pubkey)" = \
      "$(openssl x509 -in issued/node-bao-1.crt.pem -noout -pubkey)" ]
    tc=$(openssl x509 -in issued/transport-ca.crt.pem -noout -text)
    echo "$tc" | grep -q 'CA:TRUE, pathlen:0'
    echo "$tc" | grep -q 'Certificate Sign, CRL Sign'
    nc=$(openssl x509 -in issued/node-bao-1.crt.pem -noout -text)
    echo "$nc" | grep -q 'CA:FALSE'
    echo "$nc" | grep -q 'TLS Web Server Authentication, TLS Web Client Authentication'
    echo "$nc" | grep -q 'DNS:bao-1.example.test, IP Address:10.0.0.1'
    echo "$nc" | grep -q 'Digital Signature'
    # the same ticket cannot be signed twice
    ! sign transport out/dev-transport/ca-record.json issued/transport-ca.crt.pem \
      node.csr node-bao-1.ticket.json

    # gpg: one recipient per share, the holder's own subkey; it decrypts to
    # the share header and nothing else names the holder's secret.
    for i in $(seq 1 $n); do
      share=out/root/t0-$i.share.pgp
      # the card holds a tag line, then the file's share, in the root's object
      obj="cards/T0-$i/objects/5f0100"
      head -n1 "$obj" | grep -q '^trust-ops share v1 ca=root set=[0-9a-f]*$'
      tail -n +2 "$obj" | cmp - "$share"
      packets=$(gpg --list-packets "$share" 2>&1)
      [ "$(echo "$packets" | grep -c 'pubkey enc packet')" -eq 1 ]
      subkey=$(gpg --with-colons --list-keys "t0-$i@example.test" | awk -F: '/^fpr/{n++; if(n==2){print $10; exit}}')
      echo "$packets" | grep -qi "''${subkey: -16}"
      gpg "''${gpg_opts[@]}" --decrypt "$share" 2>/dev/null | head -c4 | grep -q '^TPS1'
    done

    # The audit log verifies and carries no share.
    ! grep -q -e 'TPS1' -e 'PGP' audit/*.jsonl
    mkdir -p "$out"
    echo "tier0 ca interop ok: $n shares, root, transport CA and node certificate verify" | tee "$out/SUMMARY"
  ''
