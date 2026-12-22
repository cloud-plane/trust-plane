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
# encryption subkey) and decrypts it to the share header.
#
# The binary is the dev build (`--features dev`: software cards, `--degraded`,
# threshold floor 1), which the shipped one never is; it runs with
# `--degraded`, as a build sandbox is not a ceremony host. Building it also
# runs the dev test suite (the functional `ca` and `card` tests), which is why
# this check, and not the shipped package, is where those tests run.
{ pkgs, ... }:
let
  tier0 = (
    pkgs.callPackage ../pkgs/trust-ops {
      crate = "trust-ops-tier0";
      dev = true;
    }
  );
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
        ca_names: {organization: "Example Corp", unit: "Platform Security", country: "DE"},
        custodians: $c,
        root: {threshold: 3, holders: $r, card_policy: {touch: "on", min_pin_retries: 3}},
        envs: {dev: {transport: {threshold: 3, holders: $t},
                     transport_names: {dns_names: ["bao-1.example.test"],
                                       ip_ranges: ["10.0.0.0/24"]}}}
      }' > tier0.json
    # the ceremony directory is what gets committed; shares and cards stay outside it
    mkdir ceremony
    mv tier0.json ceremony/
    mkdir ceremony/tier1
    echo '{"version":1,"env":"dev","site":"loc","operators":[{"name":"op1","fingerprint":"0000000000000000000000000000000000002001","card_serial":"T1-1"}]}' > ceremony/tier1/export.json
    pin=$(sha256sum ceremony/tier0.json | cut -d' ' -f1)

    # wrapped shares are kept outside the ceremony directory, which is committed
    shares=$(mktemp -d)
    init() {
      trust-ops-tier0 ca init --ca "$1" --env dev --ceremony-dir ceremony \
        --manifest-sha256 "$pin" --degraded \
        --actor ci --share-dir "$shares" --cards cards
    }
    init root
    init transport

    # openssl: the root is a self-signed CA with the profile's extensions.
    root=ceremony/ca/root/ca.crt.pem
    openssl verify -CAfile "$root" "$root"
    text=$(openssl x509 -in "$root" -noout -text)
    echo "$text" | grep -q 'Signature Algorithm: ecdsa-with-SHA384'
    echo "$text" | grep -q 'CA:TRUE, pathlen:2'
    echo "$text" | grep -q 'Certificate Sign, CRL Sign'
    echo "$text" | grep -q 'Public-Key: (384 bit)'
    echo "$text" | grep -q 'Subject:.*CN *= *example Root CA'

    # openssl: the transport CSR proves possession of its key.
    csr=ceremony/ca/dev-transport/ca.csr.pem
    openssl req -in "$csr" -verify -noout 2>&1 | grep -q 'verify OK'
    openssl req -in "$csr" -noout -subject | grep -q 'example dev-transport CA'
    # openssl reads the name parts back in the order C, O, OU, CN
    sub=$(openssl x509 -in "$root" -noout -subject -nameopt RFC2253)
    [ "$sub" = "subject=CN=example Root CA (DEV),OU=Platform Security,O=Example Corp,C=DE" ] \
      || { echo "root subject: $sub"; exit 1; }
    # the default rendering lists them in encoding order, C first
    openssl x509 -in "$root" -noout -subject | grep -q 'C *= *DE, *O *= *Example Corp, *OU *= *Platform Security, *CN *= *example Root CA (DEV)'
    openssl req -in "$csr" -noout -subject -nameopt RFC2253 | grep -q 'CN=example dev-transport CA,OU=Platform Security,O=Example Corp,C=DE'

    # `ca sign`: the root signs the transport CA, the transport CA signs a node.
    for i in $(seq 1 $n); do
      gpg --armor --export-secret-keys "t0-$i@example.test" > "cards/T0-$i/openpgp.key"
      echo "" > "cards/T0-$i/pin"
    done
    # the CA's record and certificate are found in the ceremony directory, and
    # the certificate goes to ceremony/issued/<ticket id>/; the root takes no --env
    sign() { # ca, csr, ticket, [extra]
      ca=$1; csr=$2; ticket=$3; shift 3
      trust-ops-tier0 ca sign --ca "$ca" --ceremony-dir ceremony \
        --manifest-sha256 "$pin" --degraded \
        --actor ci --csr "$csr" --ticket "$ticket" --cards cards "$@"
    }
    ticket() { # id ca profile cn san-json ttl csr for_ca
      jq -n --arg id "$1" --arg ca "$2" --arg profile "$3" --arg cn "$4" \
        --argjson san "$5" --argjson ttl "$6" --arg h "$(sha256sum "$7" | cut -d' ' -f1)" \
        --arg for "$8" \
        '{id:$id, ca:$ca, env:"dev", csr_sha256:$h, profile:$profile,
          subject_cn:$cn, san:$san, ttl_days:$ttl, for_ca:(if $for == "" then null else $for end)}' > "$1.ticket.json"
    }
    ticket transport-ca root sub-ca "example dev-transport CA" '[]' 365 "$csr" dev-transport
    sign root "$csr" transport-ca.ticket.json

    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
      -subj "/CN=bao-1" -keyout node.key -out node.csr
    ticket node-bao-1 dev-transport node bao-1 '["bao-1.example.test","10.0.0.1"]' 90 node.csr ""
    sign transport node.csr node-bao-1.ticket.json --env dev

    openssl verify -CAfile "$root" ceremony/issued/transport-ca/cert.crt.pem
    openssl verify -CAfile "$root" -untrusted ceremony/issued/transport-ca/cert.crt.pem ceremony/issued/node-bao-1/cert.crt.pem
    # The requester's key is the certificate's key.
    [ "$(openssl req -in node.csr -noout -pubkey)" = \
      "$(openssl x509 -in ceremony/issued/node-bao-1/cert.crt.pem -noout -pubkey)" ]
    openssl x509 -in ceremony/issued/transport-ca/cert.crt.pem -noout -subject -nameopt RFC2253 \
      | grep -q 'CN=example dev-transport CA,OU=Platform Security,O=Example Corp,C=DE'
    openssl x509 -in ceremony/issued/node-bao-1/cert.crt.pem -noout -issuer -nameopt RFC2253 \
      | grep -q 'CN=example dev-transport CA,OU=Platform Security,O=Example Corp,C=DE'
    tc=$(openssl x509 -in ceremony/issued/transport-ca/cert.crt.pem -noout -text)
    echo "$tc" | grep -q 'CA:TRUE, pathlen:0'
    echo "$tc" | grep -q 'Certificate Sign, CRL Sign'
    echo "$tc" | grep -q 'Name Constraints: critical'
    echo "$tc" | grep -q 'IP:10.0.0.0/255.255.255.0'
    nc=$(openssl x509 -in ceremony/issued/node-bao-1/cert.crt.pem -noout -text)
    echo "$nc" | grep -q 'CA:FALSE'
    echo "$nc" | grep -q 'TLS Web Server Authentication, TLS Web Client Authentication'
    echo "$nc" | grep -q 'DNS:bao-1.example.test, IP Address:10.0.0.1'
    echo "$nc" | grep -q 'Digital Signature'
    # the same ticket cannot be signed twice
    ! sign transport node.csr node-bao-1.ticket.json --env dev

    # gpg: one recipient per share, the holder's own subkey; it decrypts to
    # the share header and nothing else names the holder's secret.
    for i in $(seq 1 $n); do
      share=$shares/root/t0-$i.share.pgp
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
    ! grep -q -e 'TPS1' -e 'PGP' ceremony/audit/*.jsonl

    # The ceremony directory is what gets committed: it holds no wrapped
    # share, the chain files verify with openssl, and `verify` accepts the tree
    # with no card (the cards are gone) and no host gate.
    [ -z "$(find ceremony -name '*.share.pgp')" ]
    openssl verify -CAfile "$root" -untrusted ceremony/issued/node-bao-1/chain.pem ceremony/issued/node-bao-1/cert.crt.pem
    cmp ceremony/issued/transport-ca/cert.crt.pem ceremony/ca/dev-transport/ca.crt.pem
    rm -r cards
    trust-ops-tier0 verify --ceremony-dir ceremony --manifest-sha256 "$pin" 2>&1 | tee verify.out
    grep -q 'verify ok: 2 CA records, 2 CA certificates, 2 issued' verify.out
    # and refuses it altered
    cp ceremony/ca/root/ca-record.json record.bak
    sed -i 's/"threshold": 3/"threshold": 2/' ceremony/ca/root/ca-record.json
    ! trust-ops-tier0 verify --ceremony-dir ceremony --manifest-sha256 "$pin"
    cp record.bak ceremony/ca/root/ca-record.json
    mkdir -p "$out"
    echo "tier0 ca interop ok: $n shares, root, transport CA and node certificate verify" | tee "$out/SUMMARY"
  ''
