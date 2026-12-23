---
title: "Development: Lab, Tier 0"
linkTitle: "Tier 0"
weight: 2
---

The offline root: the key every certificate here comes from. It is generated in
memory, split 3 of 5 onto custodians' cards and never written whole. The root
then signs the transport CA, which certifies the nodes. In production five
people who do not operate the cluster do this on an air-gapped host:
[the ceremony](../root-ca-ceremony.md).

## Choose a setup

The ceremony needs no virtual machines. Pick one; every command after this
section is the same. For the shipped tool on an offline machine with cards in a
reader, see the [ceremony machine](ceremony.md) instead.

### Rehearse on its own

Nothing else needed. From the repository root inside `nix develop`:

```bash
W=$HOME/trust-lab/tier0-rehearsal
C=$W/ceremony K=$W/cards P=$W/people T=$W/tickets
mkdir -p $C/tier1 $C/audit $K $P $T
sha() { sha256sum "$1" | cut -d' ' -f1; }
```

The tool refuses a custodian who is also a cluster operator, so it wants the
operators' export. There is no cluster here; write a stand-in:

```bash
jq -n '{version: 1, env: "dev", site: "lab", operators: [
  {name: "alice", fingerprint: ("A" * 40), card_serial: "LAB-T1-1"}
]}' > $C/tier1/lab.json
```

### Make the root the lab will use

For a lab whose nodes you go on to [initialise](tier1-init.md). It needs the
[machines](tier1-build.md#create-the-machines), and the operator keys and roster:

```bash
. lab/env.sh            # in every new shell; sets C, K, P, T and sha
lab/trust-lab roster    # operators alice, bob, carol, and their export
mkdir -p $C/audit $K $T
jq . $C/tier1/lab.json
```

`roster` is what production does with [`lib.mkInventory`](../consuming.md#libmkinventory)
and the [operator export](../tier1-cli.md#the-operator-export). With `--yubikey`
it takes `alice`'s key from the plugged-in card; that path has not been run.

`lab/trust-lab tier0` then does the rest of this page at once. Do not do both.

## Initialise Tier 0

Script: `lab/trust-lab tier0` runs `roster validate`, `ca init`, `ca sign` and
`verify` once and prints each. Below you run `trust-ops-tier0` yourself. All its
commands and options: [Tier 0 CLI](../tier0-cli.md).

### The tool

Ceremony host. The dev build adds software cards (`--cards DIR`) and
`--degraded`, and refuses `--env prod`:

```bash
cargo build --manifest-path pkgs/trust-ops/Cargo.toml --features dev --bin trust-ops-tier0
PATH=$PWD/pkgs/trust-ops/target/debug:$PATH
trust-ops-tier0 --help
trust-ops-tier0 env check --env dev              # refused: this is no ceremony host
trust-ops-tier0 env check --env dev --degraded   # the same findings, bypassed
```

Read what it checks: a network interface up, swap, core dumps, `ptrace_scope`.
The shipped binary has no `--degraded`; the ceremony host must pass.

### Custodians

Five custodians, each with an OpenPGP key and a card holding it. A real
custodian brings a YubiKey; this stands in for that:

```bash
for i in 1 2 3 4 5; do
  home=$P/t0-$i; card=$K/LAB-T0-$i
  mkdir -m 700 -p $home; mkdir -p $card
  g() { gpg --homedir $home --batch --quiet --pinentry-mode loopback --passphrase '' "$@"; }
  g --quick-generate-key "t0-$i <t0-$i@trust-lab.invalid>" ed25519 cert 0
  fpr=$(g --with-colons --list-keys | awk -F: '/^fpr:/ {print $10; exit}')
  g --quick-add-key $fpr cv25519 encr 0
  g --armor --export-secret-keys $fpr > $card/openpgp.key
  echo on > $card/touch; echo 3 > $card/pinretry; echo > $card/pin
  jq -n --arg n t0-$i --arg s LAB-T0-$i --arg f $fpr --arg k "$(g --armor --export $fpr)" \
    '{name: $n, card_serial: $s, fingerprint: $f, public_key_armor: $k}' > $K/t0-$i.json
done
```

### The manifest

`tier0.json` says who holds which CA, how many must agree, and what the CAs below
may certify:

```bash
jq -s --arg domain trust.example.org '{
  root_of_trust: "trust-lab",
  custodians: .,
  root: {threshold: 3, holders: [.[] | {name}], card_policy: {touch: "on", min_pin_retries: 3}},
  envs: {dev: {
    transport: {threshold: 3, holders: [.[] | {name}]},
    transport_names: {
      dns_names: ["trust-node-01", "trust-node-02", "trust-node-03"],
      ip_ranges: ["192.168.122.11/32", "192.168.122.12/32", "192.168.122.13/32"]
    },
    intermediates: {
      "pki-infra": {dns_names: ["trust-node-01", "trust-node-02", "trust-node-03", "spire-server"]},
      "pki-spire": {trust_domain: $domain}
    }
  }}
}' $K/t0-{1,2,3,4,5}.json > $C/tier0.json
pin=$(sha $C/tier0.json)
```

`trust.example.org` is the lab nodes' `trust.domain`.

The **pin** is the manifest's hash. Every command below takes it and refuses a
manifest that changed. In production each custodian compares it with the signed
commit.

### Validate and look at the cards

```bash
trust-ops-tier0 roster validate --env dev --degraded \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
trust-ops-tier0 card list --env dev --degraded --cards $K --serial LAB-T0-1 \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
```

`card list` shows one card: the objects the manifest gives its holder, all
`empty` now, the touch setting and the PIN tries. `--actor` names who runs it;
every such run writes a file under `$C/audit`.

### Create the root

No `--env`: the root belongs to none.

```bash
trust-ops-tier0 ca init --ca root --degraded --cards $K \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
jq . $C/ca/root/ca-record.json
openssl x509 -in $C/ca/root/ca.crt.pem -noout -subject -dates
```

The tool checks every card, generates the key in memory, splits it, writes one
wrapped share to each card, reads it back and wipes the key. The record is
public: threshold, holders and the hash of each share.

Check what is on a card against the record:

```bash
trust-ops-tier0 card list --env dev --degraded --cards $K --serial LAB-T0-1 \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
holder=$(jq -c '.holders[] | select(.name == "t0-1")' $C/ca/root/ca-record.json)
trust-ops-tier0 card attest --env dev --degraded --cards $K --serial LAB-T0-1 \
  --object $(jq -r .piv_object <<<"$holder") \
  --expect-sha256 $(jq -r .artifact_sha256 <<<"$holder") \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
```

A custodian does this to show the share is still the one the ceremony wrote,
without reading it out.

### Create the transport CA

```bash
trust-ops-tier0 ca init --ca transport --env dev --degraded --cards $K \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
ls $C/ca/dev-transport
```

It has a record and a request, `ca.csr.pem`, but no certificate.

### Have the root sign it

A **ticket** authorises exactly one certificate and names the request by hash:

```bash
csr=$C/ca/dev-transport/ca.csr.pem
openssl req -in $csr -noout -subject
jq -n --arg h $(sha $csr) '{
  id: "transport-ca", ca: "root", env: "dev", csr_sha256: $h, profile: "sub-ca",
  subject_cn: "trust-lab dev-transport CA", san: [], ttl_days: 365, for_ca: "dev-transport"
}' > $T/transport-ca.json
cat $T/transport-ca.json

trust-ops-tier0 ca sign --ca root --degraded --cards $K \
  --csr $csr --ticket $T/transport-ca.json \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
ls $C/issued/transport-ca
```

Read the ticket before signing: it is what the witnesses agree to. The root key
was rebuilt from three cards for this one signature, then wiped. `issued/` keeps
the certificate with the ticket and request that led to it.

## Check

```bash
openssl verify -CAfile $C/ca/root/ca.crt.pem $C/ca/dev-transport/ca.crt.pem
openssl x509 -in $C/ca/dev-transport/ca.crt.pem -noout -text | grep -A8 'Name Constraints'
trust-ops-tier0 verify --ceremony-dir $C --manifest-sha256 $pin
```

- `openssl` prints `...ca.crt.pem: OK`.
- The name constraints list the three node names and addresses: this CA cannot
  certify anything else.
- `verify` ends with `verify ok`. It needs no card: any member can run it on a
  clone of the ceremony directory.

`$C` is all public: records, certificates, audit log. The key shares are only in
`$K/*/objects`.

The same `ca sign` later signs each node's certificates (`--ca transport`) and
OpenBao's intermediates (`--ca root`), on [the next page](tier1-init.md).

## Pin the root in the roster

Only with the lab's root. Operator:

```bash
mkdir -p $state/site/pki && cp $C/ca/root/ca.crt.pem $state/site/pki/root.pem
git -C $state/site add -A
w=$(nix build --no-link --print-out-paths --no-write-lock-file "$flake#write-roster")
$w/bin/write-roster $state/site/roster && git -C $state/site add -A
trust_ops roster validate
```

The operator tool now talks only to servers under this root.

## Break it

Each command must fail; the lines after it restore what it changed.

```bash
# a manifest changed after it was pinned
cp $C/tier0.json $K/tier0.json.ok
sed -i 's/"threshold": 3/"threshold": 1/' $C/tier0.json
trust-ops-tier0 roster validate --env dev --degraded \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
cp $K/tier0.json.ok $C/tier0.json

# only two of the five cards present
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
  -keyout $K/drill.key -subj /CN=trust-node-01 -out $K/drill.csr
mkdir $K/away; mv $K/LAB-T0-{3,4,5} $K/away/
jq -n --arg h $(sha $K/drill.csr) '{
  id: "drill", ca: "dev-transport", env: "dev", csr_sha256: $h, profile: "node",
  subject_cn: "trust-node-01", san: ["trust-node-01"], ttl_days: 30
}' > $T/drill.json
trust-ops-tier0 ca sign --ca transport --env dev --degraded --cards $K \
  --csr $K/drill.csr --ticket $T/drill.json \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
mv $K/away/* $K/ && rmdir $K/away && rm $T/drill.json

# a removed audit file
log=$(ls $C/audit/*ca-init* | head -1); mv $log $K/removed.jsonl
trust-ops-tier0 verify --ceremony-dir $C --manifest-sha256 $pin
mv $K/removed.jsonl $log
```

Clean up a rehearsal with `rm -rf ~/trust-lab/tier0-rehearsal`.

Next: [initialise the cluster](tier1-init.md).
