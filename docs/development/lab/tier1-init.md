---
title: "Development: Lab, Tier 1 Init"
linkTitle: "Tier 1: init"
weight: 3
---

From installed nodes and an offline root to a working cluster. Production
procedure: [OpenBao bootstrap](../openbao-bootstrap.md).

Operator shell, with the offline tool of [Tier 0](tier0.md#the-tool):

```bash
. lab/env.sh
cargo build --manifest-path pkgs/trust-ops/Cargo.toml --features dev --bin trust-ops-tier0
PATH=$PWD/pkgs/trust-ops/target/debug:$PATH
pin=$(sha $C/tier0.json)
```

`lab/card run` puts the custodians' [cards](tier0.md#cards) in the reader as the
tool asks for them.

## Transport certificates

**One of two ways:** run `lab/trust-lab tls`, **or** type the commands below.

**Purpose.** Give each node a certificate from the transport CA, so you know you
talk to your OpenBao before you give it a share. Keys are made on the node; only
requests and certificates travel.

For each node (`n=trust-node-02; ip=192.168.122.12`, and so on):

```bash
n=trust-node-01; ip=192.168.122.11
on $n sudo trust-tls install root < $C/ca/root/ca.crt.pem    # compare the fingerprint it prints
on $n sudo trust-tls csr server > $state/$n.server.csr
on $n sudo trust-tls csr client > $state/$n.client.csr

# one ticket and one signature per request; the server one carries the address too
for kind in server client; do
  id=$n-$kind-$(date +%s); csr=$state/$n.$kind.csr
  san=$([ $kind = server ] && echo "[\"$n\", \"$ip\"]" || echo "[\"$n\"]")
  jq -n --arg id $id --arg h $(sha $csr) --arg n $n --argjson san "$san" '{
    id: $id, ca: "dev-lab-transport", env: "dev", csr_sha256: $h, profile: "node",
    subject_cn: $n, san: $san, ttl_days: 360
  }' > $T/$id.json
  lab/card run trust-ops-tier0 ca sign --ca transport --env dev --site lab --degraded \
    --csr $csr --ticket $T/$id.json \
    --ceremony-dir $C --manifest-sha256 $pin --actor officer
  on $n sudo trust-tls install $kind < $C/issued/$id/chain.pem
done

on $n sudo systemctl reset-failed openbao
on $n sudo systemctl start openbao
trust_ops node seal-status --node $n      # initialized=false sealed=true
```

A certificate is valid from the second it is signed. If `install` says it is not
yet valid, the node's clock has not synchronised; wait and repeat.

## Initialise OpenBao

**One of two ways:** run `lab/trust-lab init`, **or** type the commands below.

**Purpose.** Create the data key and split it: one share per operator, two
needed. It happens once in the life of a cluster.

```bash
mkdir -m 700 $state/init
trust_ops ceremony init --node trust-node-01 --actor alice \
  --out-dir $state/init --root-token-recipient bob
ls $state/init
```

Each share is encrypted to its operator; the tool never saw one in the clear. In
production hand each operator their file and have them decrypt it before going
on: the files are the only copy.

The Tier 1 profile declares two file audit devices
(`trust.openbaoRoot.auditDevices`, design 7.7). A site that wants other sinks
sets them before this step: changing them later means restarting every node.

## Unseal

**One of two ways:** run `lab/trust-lab unseal`, **or** type the commands below.

The leader first, then each follower; a follower cannot join a sealed cluster.

```bash
for n in trust-node-01 trust-node-02 trust-node-03; do
  until trust_ops node seal-status --node $n | grep -q initialized=true; do sleep 3; done
  share alice | trust_ops unseal submit --node $n --actor alice
  share bob | trust_ops unseal submit --node $n --actor bob
done
roottoken | trust_ops cluster status
```

A follower stays sealed for some seconds after the last share, until it has
joined. Expect three `voter` rows and two audit devices.

## Configure OpenBao

Script: `lab/trust-lab configure` does this and everything after it.

**Purpose.** OpenBao now runs but holds nothing. Its content is
[declared in the site repository](../openbao-bootstrap.md#the-declared-configuration)
and applied by an operator.

Three certificate identities: `alice` reads and looks after Raft, `ci` writes,
`emergency` is the break-glass. Software keys here, cards or a secret store in
production:

```bash
mkdir -p -m 700 $state/identities && mkdir -p $state/site/pki/identities
for name in alice ci emergency; do
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
    -keyout $state/identities/$name.key -out $state/identities/$name.pem -subj /CN=$name \
    -addext basicConstraints=critical,CA:FALSE -addext extendedKeyUsage=clientAuth
  cp $state/identities/$name.pem $state/site/pki/identities/
done
```

Write what OpenBao must hold into the site. This is a function because you run
it again once the CAs exist:

```bash
declare_bao() {
  cp $C/ca/dev-lab-transport/ca.crt.pem $state/site/pki/transport-ca.pem
  touch $state/site/roster/bao.json && git -C $state/site add -A
  w=$(nix build --no-link --print-out-paths --no-write-lock-file "$flake#write-bao-config")
  $w/bin/write-bao-config $state/site/roster && git -C $state/site add -A
}
declare_bao
roottoken | trust_ops bao apply --actor bob     # no CA is declared yet
```

The CA keys are made inside OpenBao and stay there. etcd and PostgreSQL each get
a self-signed CA of their own; only the public certificate comes out, and the
site pins it:

```bash
for m in pki-etcd pki-db; do
  roottoken | trust_ops bao generate-ca --mount $m --actor bob > $state/site/pki/$m.pem
done
```

SPIRE's CA is an intermediate: the offline root signs its request.

```bash
m=pki-spire
roottoken | trust_ops bao csr --mount $m --actor bob > $state/$m.csr
id=$m-$(date +%s)
jq -n --arg id $id --arg h $(sha $state/$m.csr) --arg m $m '{
  id: $id, ca: "root", env: "dev", csr_sha256: $h, profile: "bao-intermediate",
  subject_cn: "trust-lab dev-lab-\($m) CA", san: [], ttl_days: 365, site: "lab"
}' > $T/$id.json
lab/card run trust-ops-tier0 ca sign --ca root --degraded \
  --csr $state/$m.csr --ticket $T/$id.json \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
# the certificate alone: the trust bundle ends here, not at the root
roottoken | trust_ops bao import-signed --mount $m --actor bob $C/issued/$id/cert.crt.pem
cp $C/issued/$id/cert.crt.pem $state/site/pki/$m.pem
declare_bao
roottoken | trust_ops bao verify                # exit 0: everything declared is there
```

## Retire the root token

**Purpose.** Nobody should hold a token that can do everything. It is revoked
only once `ci` has proven that it can write.

```bash
{ echo "$(roottoken)"; login ci; } | trust_ops bao retire-root --actor bob
touch $state/root-retired                       # tells the script
login emergency | trust_ops bao verify          # try the break-glass once
```

## Node services

**Purpose.** etcd, Patroni and SPIRE need certificates from `pki-etcd` and
`pki-db`, which each node now fetches with its transport certificate. First the
nodes get the two CA certificates they are to trust, pinned by `site.nix`:

```bash
lab/trust-lab deploy
```

```bash
nodes="trust-node-01 trust-node-02 trust-node-03"
for n in $nodes; do
  on $n sudo systemctl reset-failed trust-certs-renew
  on $n sudo systemctl start trust-certs-renew
done
# all three before waiting: etcd has no quorum alone
for n in $nodes; do
  on $n sudo systemctl reset-failed etcd patroni
  on $n sudo systemctl start --no-block etcd patroni
done
on trust-node-01 sudo patronictl list           # one Leader, two streaming
```

On the Patroni leader (here `trust-node-01`; use the one `list` shows):

```bash
on trust-node-01 "sudo runuser -u patroni -- psql -h /run/patroni-pg -U postgres -c 'CREATE ROLE spire LOGIN' -c 'CREATE DATABASE spire OWNER spire'"
for n in $nodes; do
  on $n sudo systemctl reset-failed spire-server
  on $n sudo systemctl restart --no-block spire-server
done
lab/trust-lab verify
```

Next: [day 2](tier1-day2.md).
