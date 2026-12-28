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
#  - `roster validate` accepts the roster `mkInventory` derives from the fleet (the Tier 0
#    custody document is separate, see the `trust-ops-tier0` tests);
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
{
  self,
  lib,
  pkgs,
  ...
}:
let
  trust-ops = pkgs.callPackage ../pkgs/trust-ops { };
  # The dev build of the offline tool (`--degraded`): the
  # sandbox is no ceremony host. The same derivation as `trust-ops-tier0-ca`.
  tier0 = pkgs.callPackage ../pkgs/trust-ops {
    crate = "trust-ops-tier0";
    dev = true;
  };

  # The roster's nodes are the fleet's own (design 12.5): addresses, the API port
  # and the operator listener port come from the evaluated configuration, through
  # `lib.mkInventory`. The operators' keys and the CA exist only at run time, so
  # the script fills them into this roster.
  armor = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----";
  fleet = self.lib.mkFleet {
    nodes.node-01 = {
      address = "127.0.0.1";
      modules = [
        {
          system.stateVersion = "25.11";
          trust.openbaoRoot.apiPort = 18200;
          trust.openbaoRoot.operatorListener.port = 18210;
        }
      ];
    };
    operatorTrustFile = self.lib.mkOperatorTrust {
      inherit pkgs;
      manifest.operators = [
        {
          name = "alice";
          operator_cert_sha256 = "cbc1c9583eb7e77d6fb929c337209893898a41c5c1ddb46972b3bf869ad2b154";
        }
      ];
      certs.alice = ./fixtures/operator-trust/alice.pem;
    };
  };
  # The configuration of the baseline node's OpenBao, through `lib.mkBaoConfig`.
  # The CA and the audit paths exist only at run time, so the script fills them in.
  baoConfig = self.lib.mkBaoConfig {
    inherit pkgs;
    fleet = {
      names = [ "node-02" ];
      nixosConfigurations.node-02.config.trust.openbaoRoot.auditDevices = [
        {
          name = "file-1";
          filePath = "audit-1.log";
        }
        {
          name = "file-2";
          filePath = "audit-2.log";
        }
      ];
    };
    transportCa = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----";
    # placeholders too: the script makes the keys
    identities = {
      admins.alice = {
        certificate = ./fixtures/operator-trust/alice.pem;
        operator = true;
      };
      ci = ./fixtures/operator-trust/bob.pem;
      emergency = ./fixtures/identities/emergency.pem;
    };
  };
  inventory = self.lib.mkInventory {
    inherit pkgs fleet;
    rootOfTrust = "e2e";
    site = "e2e";
    env = "dev";
    threshold = 2;
    operators = lib.genAttrs [ "op1" "op2" "op3" ] (name: {
      role = "custodian";
      fingerprint = "0000000000000000000000000000000000000000";
      publicKey = armor;
      cardSerial = "T1-${lib.removePrefix "op" name}";
    });
  };
  script = pkgs.writeShellScript "trust-ops-e2e-check" ''
    set -euo pipefail
    mkdir -p "$out"

    BAO="${pkgs.openbao}/bin/bao"
    GPG="${pkgs.gnupg}/bin/gpg"
    JQ="${pkgs.jq}/bin/jq"
    OPENSSL="${pkgs.openssl}/bin/openssl"
    CURL="${pkgs.curl}/bin/curl"
    TO="${trust-ops}/bin/trust-ops"
    T0="${tier0}/bin/trust-ops-tier0"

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

    echo "== roster: the fleet's nodes (mkInventory), this run's keys and CA =="
    "$JQ" \
      --rawfile ca transport.pem \
      --rawfile a1 pub1.asc --rawfile a2 pub2.asc --rawfile a3 pub3.asc \
      --arg f1 "$(cat fingerprint1)" --arg f2 "$(cat fingerprint2)" --arg f3 "$(cat fingerprint3)" '
      .api_ca_pem = $ca
      | .operators |= map(
          if .name == "op1" then .fingerprint = $f1 | .public_key_armor = $a1
          elif .name == "op2" then .fingerprint = $f2 | .public_key_armor = $a2
          else .fingerprint = $f3 | .public_key_armor = $a3 end)' \
      ${inventory.file} > manifest.json
    "$JQ" -e '.nodes[0].api_url == "https://127.0.0.1:18200"
      and .nodes[0].operator_url == "https://127.0.0.1:18210"' manifest.json >/dev/null
    "$TO" roster validate manifest.json --no-custodians

    # every stderr line of the tool is tagged; stdout carries results only
    tagged() { ! grep -qvE '^(\[(ERROR|WARN |INFO )\] |        )' "$1"; }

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
    grep -q '\[ERROR\].*requires a client identity' noid.err
    tagged noid.err
    "$TO" node seal-status --manifest manifest.json --node node-01 $ID 2>/dev/null \
      | grep -q 'initialized=false sealed=true'

    echo "== site directory: the pinned roster and the environment replace the options =="
    mkdir -p site
    cp manifest.json site/roster.json
    PIN=$(sha256sum site/roster.json | cut -d' ' -f1)
    # an operator's day: the site is set once, a command names only its task
    daily() {
      TRUST_OPS_SITE_DIR=site TRUST_OPS_ROSTER_SHA256=$PIN TRUST_OPS_NODE=node-01 \
        TRUST_OPS_CLIENT_CERT=alice.pem TRUST_OPS_CLIENT_KEY=alice.key "$TO" "$@"
    }
    daily node seal-status 2>daily.err | grep -q 'initialized=false sealed=true'
    if grep -q 'not pinned' daily.err; then echo "FAIL: a pinned run warned"; exit 1; fi
    if "$TO" node seal-status --site-dir site --node node-01 $ID \
      --roster-sha256 "$(printf 0%.0s $(seq 64))" 2>pin.err; then
      echo "FAIL: a wrong pin was accepted"; exit 1
    fi
    grep -q '\[ERROR\].*roster pin' pin.err
    tagged pin.err
    "$TO" node seal-status --site-dir site --node node-01 $ID 2>unpinned.err >/dev/null
    grep -q '\[WARN \] roster not pinned: sha256 '"$PIN" unpinned.err
    tagged unpinned.err

    echo "== ceremony init: wrapped shares, encrypted artifacts, key-free manifest =="
    # no roster command of this site runs without the Tier 0 custodians
    "$JQ" -n '{version: 1, overlap_exceptions: [], custodians: [
      {name: "t0-1", fingerprint: ("0" * 36 + "1001"), card_serial: "T0-1"}]}' > site/custodians.json
    daily ceremony init --actor alice --out-dir artifacts 2>init.err | tee init.out
    grep -q '\[INFO \] audit log: site/audit/' init.err
    grep -q "\"custodians_sha256\":\"$(sha256sum site/custodians.json | cut -d' ' -f1)\"" \
      site/audit/*init.jsonl
    tagged init.err
    for i in 1 2 3; do test -s artifacts/op$i.pgp; done
    test -s artifacts/root-token.pgp
    ( cd artifacts && sha256sum -c MANIFEST.sha256 )
    # artifacts are ciphertext only: no 66-hex plaintext share anywhere
    if grep -rqE '^[0-9a-f]{66}$' artifacts; then echo "FAIL: secret material found (grep -rqE ^[0-9a-f]{66} artifacts)"; exit 1; fi
    daily node seal-status 2>/dev/null | grep -q 'initialized=true sealed=true'

    echo "== a second init refuses =="
    if daily ceremony init --actor alice --out-dir artifacts2 2>init2.err >init2.out; then
      echo "FAIL: re-initialised"; exit 1
    fi
    grep -q '\[ERROR\].*already initialised' init2.err
    tagged init2.err
    test ! -s init2.out || { echo "FAIL: a refused run printed a result"; exit 1; }

    echo "== modes: artifacts and audit logs are owner-only =="
    for f in artifacts/* site/audit/*.jsonl; do
      test "$(stat -c %a "$f")" = 600 || { echo "FAIL: $f is not 0600"; exit 1; }
    done
    test "$(stat -c %a site/audit)" = 700 || { echo "FAIL: audit dir is not 0700"; exit 1; }

    echo "== a roster name that collides with a reserved artifact is refused up front =="
    mkdir -p site-reserved
    "$JQ" '.operators[0].name = "root-token"' manifest.json > site-reserved/roster.json
    if "$TO" ceremony init --no-custodians --site-dir site-reserved --node node-01 $ID --actor alice \
      --out-dir artifacts3 2>res.err >/dev/null; then
      echo "FAIL: reserved name accepted"; exit 1
    fi
    grep -q 'reserved artifact name' res.err
    tagged res.err
    test -z "$(ls -A artifacts3 2>/dev/null)" || { echo "FAIL: files left behind"; exit 1; }

    echo "== threshold unseal: holder decrypts own artifact, share on stdin =="
    share() { GNUPGHOME="$WORK/op$1" "$GPG" --batch --quiet --pinentry-mode loopback \
      --passphrase "" --decrypt "artifacts/op$1.pgp" 2>/dev/null; }
    SH1=$(share 1)
    [ "''${#SH1}" = 66 ]
    echo "$SH1" | daily unseal submit --actor op1 2>/dev/null | tee u1.out
    grep -q 'still sealed' u1.out

    echo "== junk and ciphertext on stdin never reach the network =="
    if echo "hunter2" | daily unseal submit --actor op2 2>junk.err; then
      echo "FAIL: junk accepted"; exit 1; fi
    grep -q '\[ERROR\].*not a plaintext unseal share' junk.err
    tagged junk.err
    if xxd -p artifacts/op2.pgp | tr -d '\n' | daily unseal submit --actor op2 2>ct.err; then
      echo "FAIL: ciphertext accepted"; exit 1; fi
    grep -q 'not a plaintext unseal share' ct.err

    SH2=$(share 2)
    echo "$SH2" | daily unseal submit --actor op2 2>/dev/null | tee u2.out
    grep -q 'unsealed' u2.out
    daily node seal-status 2>/dev/null | grep -q 'initialized=true sealed=false'

    echo "== audit logs verify and contain no secret =="
    n=0
    for f in site/audit/*.jsonl; do
      "$TO" audit verify "$f" >/dev/null
      n=$((n + 1))
    done
    [ "$n" -ge 4 ]
    if grep -rqF "$SH1" site/audit; then echo "FAIL: secret material found (grep -rqF SH1 audit)"; exit 1; fi
    if grep -rqF "$SH2" site/audit; then echo "FAIL: secret material found (grep -rqF SH2 audit)"; exit 1; fi
    if grep -rqF "$(base64 -w0 artifacts/op1.pgp)" site/audit; then echo "FAIL: secret material found (grep -rqF (base64 -w0 artifacts/op1.pg)"; exit 1; fi
    grep -q '"action":"unseal_submit"' site/audit/*.jsonl
    grep -q 'client_cert_sha256' site/audit/*.jsonl
    grep -q "\"roster_sha256\":\"$PIN\"" site/audit/*.jsonl
    # one chained file per ceremony: a tampered line is detected
    f=$(ls site/audit/*init.jsonl | head -n1)
    sed 's/"outcome":"ok"/"outcome":"fail"/' "$f" > tampered.jsonl
    if "$TO" audit verify tampered.jsonl 2>/dev/null; then
      echo "FAIL: tamper not detected"; exit 1; fi

    echo "== across the tiers: the Tier 1 export is what the offline tool checks =="
    mkdir -p cer/tier1
    "$TO" roster export-operators --site-dir site --roster-sha256 "$PIN" \
      --out cer/tier1/e2e.json | tee export.out
    grep -q "$(sha256sum cer/tier1/e2e.json | cut -d' ' -f1)" export.out
    # five Tier 0 custodians, disjoint from the three operators
    t0doc() {
      "$JQ" -n --arg clash "$1" --arg fp "$(cat fingerprint1)" '
        def c($i): {name: "t0-\($i)", fingerprint: (if $clash == "yes" and $i == 1 then $fp else (("\(4096 + $i)") | ("0" * (40 - length)) + .) end),
                    public_key_armor: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----",
                    card_serial: "T0-\($i)"};
        def h: [range(1; 6) | {name: "t0-\(.)"}];
        {root_of_trust: "e2e", custodians: [range(1; 6) | c(.)],
         root: {threshold: 3, holders: h, card_policy: {touch: "on", min_pin_retries: 3}},
         envs: {dev: {sites: {e2e: {trust_domain: "e2e.test", piv_object: "5fc10e",
                                transport: {threshold: 3, holders: h}}}}}}'
    }
    t0doc no > cer/tier0.json
    T0PIN=$(sha256sum cer/tier0.json | cut -d' ' -f1)
    "$T0" roster validate --ceremony-dir cer --env dev --manifest-sha256 "$T0PIN" \
      --actor officer --degraded >t0.out 2>t0.err || { cat t0.out t0.err; exit 1; }
    grep -q 'tier 0 roster ok' t0.out || { cat t0.out t0.err; exit 1; }
    tagged t0.err
    # the same person on both tiers: the offline check refuses
    t0doc yes > cer/tier0.json
    T0PIN=$(sha256sum cer/tier0.json | cut -d' ' -f1)
    if "$T0" roster validate --ceremony-dir cer --env dev --manifest-sha256 "$T0PIN" \
      --actor officer --degraded >t0clash.out 2>t0clash.err; then
      echo "FAIL: a fingerprint on both tiers was accepted"; exit 1
    fi
    grep -q 'tier 0 roster INVALID' t0clash.out
    grep -q E_OVERLAP_KEY t0clash.out
    # and the other way round: the online tool refuses the same person
    custodians() {
      t0doc "$1" > cer/tier0.json
      rm -f site/custodians.json
      "$T0" roster export-custodians --ceremony-dir cer \
        --manifest-sha256 "$(sha256sum cer/tier0.json | cut -d' ' -f1)" --out site/custodians.json
    }
    custodians no
    "$TO" roster validate --site-dir site --roster-sha256 "$PIN" | grep -q 'roster ok'
    custodians yes
    if "$TO" roster validate --site-dir site --roster-sha256 "$PIN" >t1clash.out; then
      echo "FAIL: the online tool accepted a custodian"; exit 1
    fi
    grep -q E_OVERLAP_KEY t1clash.out

    echo "== baseline: no operator listener, no client certificate at all =="
    "$JQ" '.nodes = [{name:"node-02",ip:"127.0.0.1",api_url:"https://127.0.0.1:18300"}]' \
      manifest.json > base.json
    "$TO" roster validate base.json --no-custodians
    mkdir data2
    cat > bao2.hcl <<EOT
    storage "raft" { path = "$WORK/data2" node_id = "node-02" }
    listener "tcp" {
      address = "127.0.0.1:18300"
      tls_cert_file = "$WORK/srv.pem"
      tls_key_file = "$WORK/srv.key"
      disable_unauthed_generate_root_endpoints = false
    }
    api_addr = "https://127.0.0.1:18300"
    cluster_addr = "https://127.0.0.1:18301"
    audit "file" "file-1" { options { file_path = "$WORK/audit-1.log" } }
    audit "file" "file-2" { options { file_path = "$WORK/audit-2.log" } }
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
    "$TO" ceremony init --no-custodians --manifest base.json --node node-02 \
      --audit-dir audit-base --actor alice --out-dir artifacts-base \
      --root-token-recipient op1 >/dev/null
    for i in 1 2 3; do test -s artifacts-base/op$i.pgp; done
    grep -q '"no_custodians":true' audit-base/*init.jsonl
    if "$TO" ceremony init --no-custodians --manifest base.json --node node-02 \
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

    echo "== configuration: all missing, apply, nothing to report =="
    token() { GNUPGHOME="$WORK/op1" "$GPG" --batch --quiet --pinentry-mode loopback \
      --passphrase "" --decrypt artifacts-base/root-token.pgp 2>/dev/null; }
    bo() { cmd=$1; shift; token | "$TO" bao "$cmd" --manifest base.json --node node-02 "$@"; }
    audited() { cmd=$1; shift; bo "$cmd" --audit-dir audit-base --actor alice "$@"; }
    applied() { audited apply --config bao.json "$@"; }
    check() { rc=0; bo verify --config bao.json >verify.out 2>verify.err || rc=$?; }
    # what lib.mkBaoConfig renders for the node, with this run's CA and paths
    for n in alice ci emergency stranger; do
      "$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 10 \
        -keyout "$n.key" -out "$n.pem" -subj "/CN=$n" \
        -addext basicConstraints=critical,CA:FALSE -addext extendedKeyUsage=clientAuth 2>/dev/null
    done
    "$JQ" --rawfile ca transport.pem --arg dir "$WORK" \
      --rawfile alice alice.pem --rawfile ci ci.pem --rawfile emergency emergency.pem '
      (.objects[] | select(has("certificate")) | .certificate) = ($ca | rtrimstr("\n"))
      | reduce ("alice", "ci", "emergency") as $n (.;
          .objects["auth/cert/certs/\($n)"].certificate = ($ARGS.named[$n] | rtrimstr("\n")))
      | .audit |= with_entries(.value.file_path = "\($dir)/\(.key | sub("file"; "audit")).log")
    ' ${baoConfig.file} >bao.json
    # the standby-free single node answers once it has taken over
    up=0
    for _ in $(seq 1 60); do
      check; [ "$rc" = 2 ] && { up=1; break; }
      sleep 1
    done
    [ "$up" = 1 ] || { cat verify.err; exit 1; }
    cat verify.out
    grep -q '^missing sys/mounts/pki-db' verify.out
    grep -q 'bao secrets enable -path=pki-db -max-lease-ttl=8760h pki' verify.out
    if grep -q '^unknown' verify.out; then echo "FAIL: a fresh OpenBao has unknowns"; exit 1; fi
    applied >apply.out || { cat apply.out; exit 1; }
    applied_sha256=$(sha256sum bao.json | cut -d' ' -f1)
    check
    [ "$rc" = 0 ] || { cat verify.out; exit 1; }
    if echo not-the-token | "$TO" bao verify --manifest base.json --node node-02 \
      --config bao.json >/dev/null 2>bad.err; then
      echo "FAIL: a wrong token was accepted"; exit 1; fi
    grep -q '403' bad.err

    API=https://127.0.0.1:18300/v1
    api() { # method, path, [body]
      "$CURL" -sf --cacert transport.pem -X "$1" -H "X-Vault-Token: $(token)" \
        ''${3:+-d "$3"} "$API/$2"
    }

    echo "== the verifying identity reads everything and changes nothing =="
    reader=$(api POST auth/token/create '{"policies":["bao-verify"],"no_default_policy":true}' \
      | "$JQ" -r .auth.client_token)
    echo "$reader" | "$TO" bao verify --manifest base.json --node node-02 --config bao.json \
      >reader.out || { cat reader.out; exit 1; }
    [ "$("$CURL" -s -o /dev/null -w '%{http_code}' --cacert transport.pem \
      -H "X-Vault-Token: $reader" -X PUT -d '{"policy":""}' "$API/sys/policies/acl/x")" = 403 ]

    echo "== closed world: what nobody declared is found, and only named things go =="
    api POST sys/policies/acl/backdoor '{"policy":"path \"*\" { capabilities = [\"sudo\"] }"}'
    api POST auth/cert/certs/backdoor \
      "$("$JQ" -n --rawfile c transport.pem '{certificate:$c, token_policies:["backdoor"]}')"
    api POST sys/mounts/hidden '{"type":"kv"}'
    api POST pki-db/roles/node-node-02 \
      "$("$JQ" -c '.objects["pki-db/roles/node-node-02"] + {allow_subdomains: true}' bao.json)"
    check
    [ "$rc" = 2 ]
    cat verify.out
    grep -q '^unknown sys/policies/acl/backdoor' verify.out
    grep -q '^unknown auth/cert/certs/backdoor' verify.out
    grep -q '^unknown sys/mounts/hidden' verify.out
    grep -q '^differs pki-db/roles/node-node-02 (allow_subdomains)' verify.out
    # a plain apply puts settings back and deletes nothing
    rc=0; applied >apply.out || rc=$?
    [ "$rc" = 2 ]
    check
    if grep -q '^differs' verify.out; then echo "FAIL: not put back"; exit 1; fi
    grep -q '^unknown sys/policies/acl/backdoor' verify.out
    if applied --prune sys/mounts/hidden >/dev/null 2>&1; then
      echo "FAIL: pruned a mount"; exit 1; fi
    rc=0; applied --prune auth/cert/certs/backdoor --prune sys/policies/acl/backdoor \
      >apply.out || rc=$?
    [ "$rc" = 2 ]
    api DELETE sys/mounts/hidden
    check
    [ "$rc" = 0 ] || { cat verify.out; exit 1; }

    echo "== a configuration other than the pinned one is refused =="
    bo verify --config bao.json --config-sha256 "$applied_sha256" >/dev/null 2>&1
    if bo verify --config bao.json --config-sha256 "$(printf '0%.0s' $(seq 64))" \
      >/dev/null 2>bad.err; then echo "FAIL: a wrong pin was accepted"; exit 1; fi
    grep -q 'configuration pin' bad.err

    echo "== the built-in token method cannot be widened unnoticed =="
    api POST sys/auth/token/tune '{"max_lease_ttl":"99999h"}'
    check
    [ "$rc" = 2 ]
    grep -q '^unknown sys/auth/token (built in, but set: max_lease_ttl)' verify.out
    api POST sys/auth/token/tune '{"max_lease_ttl":"0"}'
    check
    [ "$rc" = 0 ] || { cat verify.out; exit 1; }

    echo "== the datastore CAs: self-signed, keys inside OpenBao (design 13.5) =="
    for m in pki-etcd pki-db; do
      audited generate-ca --mount "$m" >"$m.pem"
      "$OPENSSL" x509 -in "$m.pem" -noout -subject -nameopt RFC2253 | grep -q "CN=e2e dev-$m CA"
      "$OPENSSL" verify -check_ss_sig -CAfile "$m.pem" "$m.pem" >/dev/null
      if audited generate-ca --mount "$m" >/dev/null 2>again.err; then
        echo "FAIL: a second CA"; exit 1; fi
      grep -q 'already has' again.err
    done
    echo "== intermediates: key inside OpenBao, signed outside, imported =="
    printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > int.ext
    audited csr --mount pki-spire >pki-spire.csr
    if audited csr --mount pki-spire >/dev/null 2>again.err; then
      echo "FAIL: a second key over a waiting one"; exit 1; fi
    grep -q 'waiting for its certificate' again.err
    "$OPENSSL" req -in pki-spire.csr -noout -subject -nameopt RFC2253 | grep -q "CN=e2e dev-e2e-pki-spire CA"
    # the transport CA stands in for the offline root
    "$OPENSSL" x509 -req -in pki-spire.csr -CA transport.pem -CAkey transport.key \
      -CAcreateserial -days 10 -extfile int.ext -out pki-spire.pem 2>/dev/null
    # with the root, the site's trust bundle would end at the root (design 13.2)
    cat pki-spire.pem transport.pem > pki-spire.chain.pem
    if audited import-signed --mount pki-spire pki-spire.chain.pem >/dev/null 2>chain.err; then
      echo "FAIL: a chain with the root was imported"; exit 1; fi
    grep -q 'without the root' chain.err
    audited import-signed --mount pki-spire pki-spire.pem
    # a CA nobody declared is a finding until its certificate is pinned
    check
    [ "$rc" = 2 ]
    for m in pki-etcd pki-db pki-spire; do grep -q "^unknown $m/issuer/" verify.out; done
    "$JQ" --rawfile e pki-etcd.pem --rawfile d pki-db.pem --rawfile s pki-spire.pem \
      '.issuers = {"pki-etcd": $e, "pki-db": $d, "pki-spire": $s}' bao.json >pinned.json
    mv pinned.json bao.json
    check
    [ "$rc" = 0 ] || { cat verify.out; exit 1; }
    test "$(api GET 'pki-spire/issuers?list=true' | "$JQ" '.data.keys | length')" = 1
    signer=$(api GET pki-spire/config/issuers | "$JQ" -r .data.default)
    api POST pki-spire/config/issuers "{\"default\":\"$signer\",\"default_follows_latest_issuer\":true}"
    api POST pki-db/config/auto-tidy '{"enabled":true,"tidy_cert_store":true}'
    check
    grep -q '^unknown pki-spire/config/issuers' verify.out
    grep -q '^unknown pki-db/config/auto-tidy' verify.out
    api POST pki-spire/config/issuers "{\"default\":\"$signer\",\"default_follows_latest_issuer\":false}"
    api POST pki-db/config/auto-tidy '{"enabled":false,"tidy_cert_store":false}'
    check
    [ "$rc" = 0 ] || { cat verify.out; exit 1; }

    echo "== a node logs in with its transport certificate and gets its own name =="
    "$OPENSSL" req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout node.key -out node.csr -subj "/CN=node-02" 2>/dev/null
    printf 'extendedKeyUsage=clientAuth\n' > node.ext
    "$OPENSSL" x509 -req -in node.csr -CA transport.pem -CAkey transport.key \
      -CAcreateserial -days 10 -extfile node.ext -out node.pem 2>/dev/null
    login=$("$CURL" -sf --cacert transport.pem --cert node.pem --key node.key \
      -d '{"name":"node-node-02"}' "$API/auth/cert/login" | "$JQ" -r .auth.client_token)
    ask() { # mount, role, common name
      "$OPENSSL" req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout leaf.key -out leaf.csr -subj "/CN=$3" 2>/dev/null
      "$JQ" -n --rawfile csr leaf.csr --arg cn "$3" '{csr:$csr, common_name:$cn}' \
        | "$CURL" -s -o leaf.json -w '%{http_code}' --cacert transport.pem \
          -H "X-Vault-Token: $login" -d @- "$API/$1/sign/$2"
    }
    signed_by() { "$JQ" -r .data.certificate leaf.json | "$OPENSSL" verify -CAfile "$1.pem" >/dev/null 2>&1; }
    for m in pki-etcd pki-db; do
      [ "$(ask $m node-node-02 node-02)" = 200 ]
      signed_by $m || { echo "FAIL: not signed by $m"; exit 1; }
      [ "$(ask $m node-node-02 node-09)" = 400 ]
    done
    if signed_by pki-etcd; then echo "FAIL: a pki-db certificate passes as etcd's"; exit 1; fi
    [ "$(ask pki-db spire-db-client spire-server)" = 200 ]
    # SPIRE's database client gets no certificate that opens etcd
    [ "$(ask pki-etcd spire-db-client spire-server)" != 200 ]

    echo "== the configuration is audited and the token is nowhere =="
    grep -q '"action":"bao_configure"' audit-base/*.jsonl
    grep -q "\"config_sha256\":\"$applied_sha256\"" audit-base/*.jsonl \
      || { echo "FAIL: the audit log does not say which configuration was applied"; exit 1; }
    if grep -rqF "$(token)" audit-base; then echo "FAIL: the token is in the audit log"; exit 1; fi
    for f in audit-base/*.jsonl; do "$TO" audit verify "$f" >/dev/null; done

    echo "== certificate logins: each gets what is declared for it =="
    login_as() { # identity, [the certificate to present]
      "$TO" bao login --manifest base.json --node node-02 --as "$1" \
        --client-cert "''${2:-$1}.pem" --client-key "''${2:-$1}.key"
    }
    with() { # identity, command, args
      who=$1 cmd=$2; shift 2
      login_as "$who" | "$TO" bao "$cmd" --manifest base.json --node node-02 \
        --config bao.json "$@"
    }
    if login_as ci stranger >/dev/null 2>stranger.err; then
      echo "FAIL: an unpinned certificate logged in as ci"; exit 1; fi
    if login_as ci alice >/dev/null 2>&1; then echo "FAIL: alice logged in as ci"; exit 1; fi
    for n in alice ci emergency; do
      with "$n" verify >/dev/null || { echo "FAIL: $n cannot verify"; exit 1; }
    done
    api POST pki-db/roles/node-node-02 \
      "$("$JQ" -c '.objects["pki-db/roles/node-node-02"] + {allow_subdomains: true}' bao.json)"
    if with alice apply --audit-dir audit-base --actor alice >/dev/null 2>denied.err; then
      echo "FAIL: an admin wrote the configuration"; exit 1; fi
    grep -q 403 denied.err

    echo "== cluster status: an operator sees it all, and each fault is told =="
    status() { "$TO" cluster status --manifest base.json "$@"; }
    healthy=0
    for _ in $(seq 1 60); do
      login_as alice | status >status.out 2>status.err && { healthy=1; break; }
      sleep 2
    done
    [ "$healthy" = 1 ] || { cat status.out status.err; exit 1; }
    grep -Eq '^node-02 +no +leader +[0-9.]+ +voter$' status.out
    grep -q '^audit devices: file-1, file-2$' status.out
    status --unauthenticated </dev/null >status.out
    grep -Eq '^node-02 +no +leader' status.out
    rc=0; login_as ci | status >status.out 2>status.err || rc=$?
    [ "$rc" = 1 ] || { echo "FAIL: ci read the cluster"; exit 1; }
    grep -q 403 status.err
    "$JQ" '.nodes += [{name:"node-03",ip:"127.0.0.1",api_url:"https://127.0.0.1:1"}]' base.json >more.json
    rc=0; login_as alice | "$TO" cluster status --manifest more.json >status.out 2>/dev/null || rc=$?
    [ "$rc" = 2 ] || { cat status.out; exit 1; }
    grep -q '^PROBLEM node-03: cannot be read' status.out
    grep -q '^PROBLEM node-03: not a Raft voter' status.out

    echo "== the root token goes only when another writer works =="
    retire() { # the writer's identity
      { token; echo; login_as "$1"; } | "$TO" bao retire-root --manifest base.json --node node-02 \
        --config bao.json --audit-dir audit-base --actor alice
    }
    if retire ci >/dev/null 2>drift.err; then echo "FAIL: retired with drift"; exit 1; fi
    grep -q 'not as declared' drift.err || { cat drift.err; exit 1; }
    with ci apply --audit-dir audit-base --actor ci >/dev/null \
      || { echo "FAIL: ci cannot apply"; exit 1; }
    if retire alice >/dev/null 2>weak.err; then echo "FAIL: retired for a reader"; exit 1; fi
    grep -q 'cannot write' weak.err
    second=$(api POST auth/token/create '{"policies":["root"]}' | "$JQ" -r .auth.client_token)
    if retire ci >/dev/null 2>two.err; then echo "FAIL: retired beside a second root"; exit 1; fi
    grep -q 'another root token' two.err
    echo "$second" | "$TO" bao verify --manifest base.json --node node-02 --config bao.json >/dev/null
    BAO_ADDR=https://127.0.0.1:18300 BAO_CACERT=transport.pem BAO_TOKEN="$second" \
      "$BAO" token revoke -self >/dev/null
    retire ci
    if token | "$TO" bao verify --manifest base.json --node node-02 --config bao.json \
      >/dev/null 2>gone.err; then echo "FAIL: the root token still works"; exit 1; fi
    grep -q 403 gone.err
    with ci verify >/dev/null
    raft() { # identity
      "$CURL" -s -o /dev/null -w '%{http_code}' --cacert transport.pem \
        -H "X-Vault-Token: $(login_as "$1")" "$API/sys/storage/raft/configuration"
    }
    [ "$(raft alice)" = 200 ]
    [ "$(raft ci)" = 403 ]

    echo "== a quorum of shares makes a new root token =="
    # stock `bao operator generate-root` calls the authenticated endpoints of
    # OpenBao 2.7, so this is the HTTP procedure of openbao-bootstrap.md
    gr() { "$CURL" -sf --cacert transport.pem "https://127.0.0.1:18300/v1/sys/generate-root/$1" "''${@:2}"; }
    attempt=$(gr attempt -X POST)
    nonce=$(echo "$attempt" | "$JQ" -r .nonce)
    otp=$(echo "$attempt" | "$JQ" -r .otp)
    for i in 1 2; do
      bshare "$i" | "$JQ" -Rc --arg nonce "$nonce" '{key: ., nonce: $nonce}' \
        | gr update -d @- >gr.json
    done
    encoded=$("$JQ" -r .encoded_token gr.json)
    while (( ''${#encoded} % 4 )); do encoded+="="; done
    mapfile -t x < <(echo "$encoded" | base64 -d | od -An -v -tu1 -w1)
    mapfile -t y < <(printf %s "$otp" | od -An -v -tu1 -w1)
    again=$(for i in "''${!x[@]}"; do
      printf "\\$(printf %03o $(( x[i] ^ y[i] )))"; done)
    echo "$again" | "$TO" bao verify --manifest base.json --node node-02 --config bao.json >/dev/null
    for f in audit-base/*.jsonl; do "$TO" audit verify "$f" >/dev/null; done
    grep -q '"target":"root-token"' audit-base/*.jsonl

    echo "== the emergency identity writes anything; ci rebuilds what is gone =="
    "$CURL" -sf --cacert transport.pem -X DELETE \
      -H "X-Vault-Token: $(login_as emergency)" "$API/sys/mounts/pki-spire"
    rc=0; with ci apply --audit-dir audit-base --actor ci >/dev/null 2>rebuild.err || rc=$?
    [ "$rc" = 2 ] || { cat rebuild.err; exit 1; }
    login_as ci | "$TO" bao csr --manifest base.json --node node-02 --audit-dir audit-base \
      --actor ci --mount pki-spire >rebuilt.csr
    grep -q 'BEGIN CERTIFICATE REQUEST' rebuilt.csr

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
      echo "- the roster's nodes come from the fleet (mkInventory); the operator's"
      echo "  day runs from the site directory, the environment and the roster pin"
      echo "- every stderr line is level-tagged, a refused run prints no result"
      echo "- bao verify/apply: undeclared objects found, only named ones deleted; a"
      echo "  node's certificate login gets its own name and no other"
      echo "- export-operators feeds the offline tool: disjoint passes, an"
      echo "  operator fingerprint also in Tier 0 is refused"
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
