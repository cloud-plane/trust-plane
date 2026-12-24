---
title: "Development: Lab, Tier 0"
linkTitle: "Tier 0"
weight: 2
---

The offline root: the key every certificate here comes from. It is generated in
memory, split 2 of 3 onto custodians' cards and never written whole. The root
then signs the transport CA, which certifies the nodes. A dev build allows a
threshold this low; the shipped tool asks for 3 or more. In production, people
who do not operate the cluster do this on an air-gapped host:
[the ceremony](../../design/tier0/runbook.md).

## Cards

Every person in the lab has a [virtual smartcard](../testing.md) kept in one
file, `state/cards/<name>.card`, shown to the host's `pcscd` in a virtual
reader. Install the reader driver once (`sudo apt install vsmartcard-vpcd`, then
restart `pcscd`) and unplug real cards and readers.

`lab/card run <command>` works the reader for you: it puts in the card the tool
asks for, takes it out, and types the lab's PIN (`123456`) and management key.
The tool runs on the same code path as with real cards. `lab/card` alone says
which card is in; its other commands are at the top of the script.

To try your own YubiKeys among the shares, record them before the manifest is
written: `lab/card real t0-1`. The device is only read at that point. The
ceremony then writes a share to a PIV data object on it, so use a spare device,
never one that holds a real share. The tool asks for it by serial; you plug it in
and type its secrets. This path has not been run.

## Set up

No virtual machines and no lab are needed. From the repository root inside
`nix develop`:

```bash
export TRUST_LAB_DIR=$HOME/trust-lab/tier0-rehearsal
export TRUST_OPS_SIMULATED_ROOT_OK=1    # a dev build only: this is no ceremony host
state=$TRUST_LAB_DIR/state
C=$state/ceremony T=$state/tickets D=$state/drill
mkdir -p $C/tier1 $C/audit $T $D
sha() { sha256sum "$1" | cut -d' ' -f1; }
```

The tool refuses a custodian who is also a cluster operator, and checks that
against the operators' exports. No operator exists yet, so say so; the flag is
audited. The commands below take it from `$first`:

```bash
first=--no-tier1-exports
```

If you came from [building the lab's nodes](tier1-build.md) and want the root
they will trust, set up as under [With lab machines](#with-lab-machines) instead.
For the shipped tool on an offline machine with cards in a reader, see the
[ceremony machine](ceremony.md).

## Initialise Tier 0

Below you run `trust-ops-tier0` yourself. All its commands and options:
[Tier 0 CLI](../../design/tier0/cli.md).

### The tool

Ceremony host. The dev build adds `--degraded` and refuses `--env prod`:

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

Three custodians, each with an OpenPGP key on a card. A real custodian brings a
YubiKey; here a virtual card is made for each, with its key generated on it:

```bash
lab/card new t0-1 t0-2 t0-3
jq 'del(.public_key_armor)' $state/public/t0-1.json
```

### The manifest

`tier0.json` says who holds which CA, how many must agree, and what the CAs
below may certify:

```bash
jq -s --arg domain trust.example.org '
def holders: [.[] | {name}];
{
  root_of_trust: "trust-lab",
  custodians: [.[] | {name, card_serial, fingerprint, public_key_armor}],
  root: {threshold: 2, holders: holders, card_policy: {touch: "on", min_pin_retries: 3}},
  envs: {dev: {sites: {lab: {
    trust_domain: $domain,
    piv_object: "5fc10e",
    transport: {threshold: 2, holders: holders},
    transport_names: {
      dns_names: ["trust-node-01", "trust-node-02", "trust-node-03"],
      ip_ranges: ["192.168.122.11/32", "192.168.122.12/32", "192.168.122.13/32"]
    }
  }}}}
}' $state/public/t0-{1,2,3}.json > $C/tier0.json
pin=$(sha $C/tier0.json)
```

`trust.example.org` is the lab nodes' `trust.domain`, and `lab` the site of
their Tier 1 roster. The shares of the site's transport CA go to the card object
`piv_object` names.

The **pin** is the manifest's hash. Every command below takes it and refuses a
manifest that changed. In production each custodian compares it with the signed
commit.

### Validate and look at the cards

```bash
trust-ops-tier0 roster validate --env dev --degraded $first \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
lab/card run trust-ops-tier0 card list --env dev --degraded $first --serial 3237998081 \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
```

`3237998081` is the number `t0-1`'s card reports. `card list` shows one card: the objects the manifest gives its holder, all
`empty` now, the touch setting and the PIN tries. `--actor` names who runs it;
every such run writes a file under `$C/audit`.

### Create the root

No `--env`: the root belongs to none.

```bash
lab/card run trust-ops-tier0 ca init --ca root --degraded $first \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
jq . $C/ca/root/ca-record.json
openssl x509 -in $C/ca/root/ca.crt.pem -noout -subject -dates
```

The tool checks every card, generates the key in memory, splits it, writes one
wrapped share to each card, reads it back and wipes the key. The cards go into
the one reader in turn. The record is
public: threshold, holders and the hash of each share.

Check what is on a card against the record:

```bash
lab/card run trust-ops-tier0 card list --env dev --degraded $first --serial 3237998081 \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
holder=$(jq -c '.holders[] | select(.name == "t0-1")' $C/ca/root/ca-record.json)
lab/card run trust-ops-tier0 card attest --env dev --degraded $first --serial 3237998081 \
  --object $(jq -r .piv_object <<<"$holder") \
  --expect-sha256 $(jq -r .artifact_sha256 <<<"$holder") \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
```

A custodian does this to show the share is still the one the ceremony wrote,
without reading it out.

### Create the transport CA

```bash
lab/card run trust-ops-tier0 ca init --ca transport --env dev --site lab --degraded $first \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
ls $C/ca/dev-lab-transport
```

It has a record and a request, `ca.csr.pem`, but no certificate.

### Have the root sign it

A **ticket** authorises exactly one certificate and names the request by hash:

```bash
csr=$C/ca/dev-lab-transport/ca.csr.pem
openssl req -in $csr -noout -subject
jq -n --arg h $(sha $csr) '{
  id: "transport-ca", ca: "root", env: "dev", csr_sha256: $h, profile: "sub-ca",
  subject_cn: "trust-lab dev-lab-transport CA", san: [], ttl_days: 365, for_ca: "dev-lab-transport"
}' > $T/transport-ca.json
cat $T/transport-ca.json

lab/card run trust-ops-tier0 ca sign --ca root --degraded $first \
  --csr $csr --ticket $T/transport-ca.json \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
ls $C/issued/transport-ca
```

Read the ticket before signing: it is what the witnesses agree to. The root key
was rebuilt from two cards for this one signature, then wiped. `issued/` keeps
the certificate with the ticket and request that led to it.

## Check

```bash
openssl verify -CAfile $C/ca/root/ca.crt.pem $C/ca/dev-lab-transport/ca.crt.pem
openssl x509 -in $C/ca/dev-lab-transport/ca.crt.pem -noout -text | grep -A8 'Name Constraints'
trust-ops-tier0 verify $first --ceremony-dir $C --manifest-sha256 $pin
```

- `openssl` prints `...ca.crt.pem: OK`.
- The name constraints list the three node names and addresses: this CA cannot
  certify anything else.
- `verify` prints `verify ok`, then `audit head HEX`. It needs no card: any
  member can run it on a clone of the ceremony directory. Given the recorded
  head (`--audit-head HEX`), it also shows a last run cut off `audit/`.

`$C` is all public: records, certificates, audit log. The key shares are only on
the cards.

The same `ca sign` later signs each node's certificates (`--ca transport --site lab`) and
OpenBao's intermediates (`--ca root`), on [the next page](tier1-init.md).

## Break it

Each command must fail; the lines after it restore what it changed.

```bash
# a manifest changed after it was pinned
cp $C/tier0.json $D/tier0.json.ok
sed -i 's/"threshold": 2/"threshold": 1/' $C/tier0.json
trust-ops-tier0 roster validate --env dev --degraded $first \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
cp $D/tier0.json.ok $C/tier0.json

# a ticket for another request than the one handed over
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
  -keyout $D/drill.key -subj /CN=trust-node-01 -out $D/drill.csr
jq -n --arg h $(sha $C/ca/dev-lab-transport/ca.csr.pem) '{
  id: "drill", ca: "dev-lab-transport", env: "dev", csr_sha256: $h, profile: "node",
  subject_cn: "trust-node-01", san: ["trust-node-01"], ttl_days: 30
}' > $T/drill.json
lab/card run trust-ops-tier0 ca sign --ca transport --env dev --site lab --degraded $first \
  --csr $D/drill.csr --ticket $T/drill.json \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
rm $T/drill.json

# a removed audit file
log=$(ls $C/audit/*ca-init* | head -1); mv $log $D/removed.jsonl
trust-ops-tier0 verify $first --ceremony-dir $C --manifest-sha256 $pin
mv $D/removed.jsonl $log
```

Clean up a rehearsal with `rm -rf ~/trust-lab/tier0-rehearsal`.

## With lab machines

Only for a lab whose nodes you go on to [initialise](tier1-init.md). Skip this
section for a rehearsal. It needs the
[machines](tier1-build.md#create-the-machines).

### Set up, instead of the one above

This also makes the operator keys and the roster:

```bash
. lab/env.sh            # in every new shell; sets C, T and sha
lab/trust-lab roster    # operators alice, bob, carol, their cards and export
first=                  # their export exists: it is checked
D=$state/drill
mkdir -p $C/audit $T $D
jq . $C/tier1/lab.json
```

`roster` is what production does with
[`lib.mkInventory`](../consuming.md#libmkinventory) and the
[operator export](../tier1-cli.md#the-operator-export).

Then follow [Initialise Tier 0](#initialise-tier-0) and [Check](#check), and pin
the root below.

Script: `lab/trust-lab tier0` does all of that at once instead. It runs
`roster validate`, `ca init`, `ca sign` and `verify` once and prints each. Do not
do both.

### Pin the root in the roster

Operator:

```bash
mkdir -p $state/site/pki && cp $C/ca/root/ca.crt.pem $state/site/pki/root.pem
git -C $state/site add -A
trust-ops-tier0 roster export-custodians --ceremony-dir $C --manifest-sha256 $pin \
  --out $state/site/roster/custodians.json    # no operator may be one of these
w=$(nix build --no-link --print-out-paths --no-write-lock-file "$flake#write-roster")
$w/bin/write-roster $state/site/roster && git -C $state/site add -A
trust_ops roster validate
```

The operator tool now talks only to servers under this root.

Next: [initialise the cluster](tier1-init.md).
