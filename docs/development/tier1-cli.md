---
title: "Development: Tier 1 CLI (trust-ops)"
linkTitle: "Tier 1 CLI"
weight: 11
---

`trust-ops` is the online operator tool of a site: it initialises OpenBao with
PGP-wrapped shares, submits one operator's share to unseal a node, reads a
node's seal status, and validates the site's roster. This page is the command
reference and the format of the roster it reads. The tool's design is design
12.1 and 12.2, the roster is design 12.5, the audit file is design 12.3, and the
Tier 0 counterpart is the [Tier 0 CLI](../design/tier0/cli.md).

It talks to OpenBao over HTTPS, against a CA the roster pins, and never holds a
plaintext share or root token: shares are wrapped by the server to the
operators' PGP keys, and an operator's share reaches the tool on stdin only.
Every command that changes a node writes an audit file.

## The roster

The roster is one JSON file per site and env, the inventory manifest of design
12.5. It is public data: names, fingerprints, card serials, public keys and
URLs. It holds **no Tier 0 data** (the custody of the offline CAs lives in
`tier0.json`, see the
[Tier 0 CLI](../design/tier0/cli.md#the-manifest-tier0json)); a file with a
`tier0` section, or any key not listed below, is refused when it is read.

```json
{
  "root_of_trust": "example",
  "site": "dus",
  "env": "prod",
  "threshold": 2,
  "operators": [
    {
      "name": "op-1",
      "role": "custodian",
      "fingerprint": "0123456789ABCDEF0123456789ABCDEF01234567",
      "public_key_armor": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n…\n-----END PGP PUBLIC KEY BLOCK-----",
      "card_serial": "40121570"
    }
  ],
  "nodes": [
    {
      "name": "node-01",
      "ip": "10.0.0.1",
      "api_url": "https://10.0.0.1:8200",
      "operator_url": "https://10.0.0.1:8210"
    }
  ],
  "api_ca_pem": "-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----",
  "targets": { "health": "https://10.0.0.1:8200/v1/sys/health" }
}
```

| Key              | Meaning                                                                                                              |
| ---------------- | -------------------------------------------------------------------------------------------------------------------- |
| `root_of_trust`  | Name of the trust domain. Required.                                                                                  |
| `site`           | Site name. Required. It is in the audit file name and header, and in the operator export.                            |
| `env`            | `prod`, `stage` or `dev`. Required.                                                                                  |
| `threshold`      | The OpenBao unseal threshold: how many custodians' shares unseal a node. Required.                                   |
| `operators`      | The Tier 1 operators. Required.                                                                                      |
| `nodes`          | The OpenBao nodes the tool may talk to. Optional (`roster validate` and `export-operators` need none).               |
| `api_ca_pem`     | PEM of the CA the clients pin for the listener. Without it the tool refuses to connect, and `roster validate` warns. |
| `targets.health` | Health URL of the site. Optional.                                                                                    |

An operator:

| Key                    | Meaning                                                                                                                                |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `name`                 | The person. It becomes the file name of their artifact, so it may hold only letters, digits, `.`, `_` and `-`, and not start with `.`. |
| `role`                 | `custodian` holds a share and counts for the threshold. Any other role (for example `admin`) holds none.                               |
| `fingerprint`          | The OpenPGP fingerprint, 40 hex digits (v4) or 64 (v6). Spaces are ignored.                                                            |
| `public_key_armor`     | The armored OpenPGP public key of the card's encryption subkey. The server wraps this operator's share to it.                          |
| `card_serial`          | Serial of the operator's Tier 1 card.                                                                                                  |
| `operator_cert_sha256` | Optional. sha256 of the operator's PIV certificate, once enrolled.                                                                     |
| `ssh_pub`              | Optional. The operator's SSH public key (FIDO2 `sk`).                                                                                  |

A node:

| Key            | Meaning                                                                                                                                                                                                 |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `name`         | The name `--node` selects. Unique.                                                                                                                                                                      |
| `ip`           | Management address.                                                                                                                                                                                     |
| `api_url`      | The ordinary listener. `https` only. The baseline: `init` and `unseal` go here, with no client certificate.                                                                                             |
| `operator_url` | The optional operator listener, `https` only. It requires a pinned operator certificate. When a node has one the tool uses it **instead of** `api_url`, and refuses to connect without `--client-cert`. |

A node needs at least one of the two URLs to be used.

A site written in Nix does not write this file by hand: `lib.mkInventory`
derives it from the fleet (nodes, URLs, SSH keys) and the operators'
description, see [Consuming trust-plane](consuming.md#libmkinventory).

### What `roster validate` checks

Every finding is collected, not only the first, and any error fails the run.

| Code                 | Kind    | Meaning                                                                    |
| -------------------- | ------- | -------------------------------------------------------------------------- |
| `E_NAME`             | error   | An operator has an empty name.                                             |
| `E_DUPLICATE`        | error   | A name, fingerprint, card serial or node name appears twice.               |
| `E_FINGERPRINT`      | error   | Not 40 or 64 hex digits. A placeholder fails here.                         |
| `E_CARD_SERIAL`      | error   | An empty card serial.                                                      |
| `E_PUBKEY`           | error   | `public_key_armor` is not an armored OpenPGP public key.                   |
| `E_UNSEAL_THRESHOLD` | error   | `threshold` is below 2, or above the number of custodians.                 |
| `E_API_URL`          | error   | A node's `api_url` is not `https`.                                         |
| `E_OPERATOR_URL`     | error   | A node's `operator_url` is not `https`.                                    |
| `W_NO_API_CA`        | warning | No `api_ca_pem`: the tool cannot pin the listener, and refuses to connect. |

Fingerprints are unique so that artifact-to-operator assignment is
deterministic.

### The operator export

The offline tool never sees a Tier 1 roster. It checks that no person,
fingerprint or card serial is in both tiers against an **export**: a version-1
file of identities only, with no keys, certificates or URLs.

```json
{
  "version": 1,
  "env": "dev",
  "site": "dus",
  "operators": [
    { "name": "op-1", "fingerprint": "0123…4567", "card_serial": "40121570" }
  ]
}
```

`roster export-operators` writes it. The Tier 0 side reads the `*.json` files of
the ceremony directory's `tier1/`, nothing else.

## The custodian export

The check runs from this side too. `custodians.json`, beside the roster, is what
`trust-ops-tier0 roster export-custodians` wrote. `roster validate`,
`roster export-operators` and `ceremony init` refuse an operator who is also a
custodian by name, fingerprint or card (`E_OVERLAP`, `E_OVERLAP_KEY`,
`E_OVERLAP_CARD`), and refuse to run without the file. A site with no Tier 0
passes `--no-custodians`, which is refused when the file is there;
`ceremony init` records the file's hash, or the flag, in the audit header.

This catches a mistake while the roster is edited. It does not bind operators,
who can edit the file: review the commit that changes it. The offline check
remains the control.

## The site directory

Every command reads its inputs from one directory per site and env, laid out the
same way each time, as the Tier 0 tool does with its ceremony directory. The
directory belongs in the site's repository, so a change of the roster is a
reviewed, signed commit:

```text
roster.json        the roster, as `lib.mkInventory` renders it (pinned by hash)
audit/<run>.jsonl  the audit file of every run, mode 0600 in a 0700 directory
```

Point the tool at it with `--site-dir DIR`. The roster is pinned: pass the
sha256 the operators recorded from the signed commit as `--roster-sha256`, and
the tool refuses a roster that differs. Without a pin it goes on, but warns and
prints the digest to compare.

```sh
sha256sum DIR/roster.json
```

## Daily use

Every option can come from the environment, so an operator sets the site once
per shell and then runs each task with its own arguments only:

```sh
export TRUST_OPS_SITE_DIR=~/sites/dus-prod
export TRUST_OPS_ROSTER_SHA256=$(git -C "$TRUST_OPS_SITE_DIR" show HEAD:roster.json | sha256sum | cut -d' ' -f1)
export TRUST_OPS_ACTOR=op-1
export TRUST_OPS_CLIENT_CERT=~/op-1.pem TRUST_OPS_CLIENT_KEY=~/op-1.key

trust-ops node seal-status --node node-01
gpg --decrypt artifacts/op-1.pgp | trust-ops unseal submit --node node-01
trust-ops audit verify "$TRUST_OPS_SITE_DIR"/audit/dus-*-unseal.jsonl
```

An option on the command line takes precedence over its variable.

## Options the commands share

Commands that talk to OpenBao take:

| Option                         | Variable                                        | Meaning                                                                                                                                      |
| ------------------------------ | ----------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `--site-dir DIR`               | `TRUST_OPS_SITE_DIR`                            | The site directory above.                                                                                                                    |
| `--manifest FILE`              | `TRUST_OPS_MANIFEST`                            | A roster outside the site directory. Takes precedence over `--site-dir`.                                                                     |
| `--roster-sha256 HEX`          | `TRUST_OPS_ROSTER_SHA256`                       | The pin. Without it the run warns.                                                                                                           |
| `--node NAME`                  | `TRUST_OPS_NODE`                                | The node to talk to.                                                                                                                         |
| `--card-serial SERIAL`         | `TRUST_OPS_CARD_SERIAL`                         | The operator's YubiKey: the mTLS identity is its PIV 9a key (see below). Excludes `--client-cert`/`--client-key`.                            |
| `--client-cert`/`--client-key` | `TRUST_OPS_CLIENT_CERT`, `TRUST_OPS_CLIENT_KEY` | mTLS identity (PEM), both or neither. A software identity: development and tests only. Production identities live on the card (design 12.9). |

Commands that change a node also take `--actor NAME` (`TRUST_OPS_ACTOR`,
required) and `--audit-dir DIR` (`TRUST_OPS_AUDIT_DIR`, default
`<site-dir>/audit`). The audit directory is created with mode 0700, and the
actor is who the entries are recorded for.

The tool refuses to connect without a pinned CA (`api_ca_pem`), and to use an
operator listener without an identity.

### Output

Results and log lines are kept apart, as in the Tier 0 tool. A result (a digest,
a path, a verdict, the seal status) goes to stdout so it can be piped or
captured. Every other line goes to stderr: a fixed-width level tag, then the
message.

```text
[ERROR] seal-status failed: node `node-09` is not in the manifest
[WARN ] W_NO_API_CA: no api_ca_pem: clients cannot pin the listener CA
[INFO ] audit log: audit/dus-1766300000000-4242-unseal.jsonl
```

`ERROR` is a failure or a refusal, `WARN` an advisory finding, `INFO` what the
run is doing. Every level is always printed. Colour is used only on a terminal
and never when `NO_COLOR` is set. Both tools share the one implementation
(`trust-ops-core`'s `log` module). The exit status is non-zero on any error.

## The operator's card

The production identity of an operator is their YubiKey (design 12.9): the key
of PIV slot 9a is generated on the card and never leaves it, and the tool signs
the TLS handshake with it through the PIV applet over PC/SC. The card is named
by its serial.

```sh
trust-ops node seal-status --node node-01 --card-serial 40121570
```

The PIN is asked at a prompt (never an argument or a variable) and kept in
memory for the run. The key's PIN and touch policies are `ALWAYS`: **each
connection needs the PIN again, which the tool supplies, and a touch**, and the
tool says `touch the card now` when one is due. The tool makes one connection
per request, so a command that makes several requests asks for several touches.
A wrong PIN is refused before any connection and the message says how many tries
are left. Stop `gpg-agent` or `scdaemon` first if they hold the card.

The tool compares the card's certificate with the roster:
`card …: certificate SHA is operator NAME` when an operator pins it, and a
warning when none does (the node's listener would refuse it). The audit header
records `identity_kind: piv` and the certificate's hash.

Enrolment generates the key on the card and pins the certificate in the roster.
These are the `ykman` commands, run once per operator on the operator's card
(the key policy cannot be changed afterwards):

```sh
ykman -d 40121570 piv keys generate --algorithm ECCP384 \
  --pin-policy ALWAYS --touch-policy ALWAYS 9a op-1.pub.pem
ykman -d 40121570 piv certificates generate --subject "CN=op-1" \
  --valid-days 365 9a op-1.pub.pem
ykman -d 40121570 piv certificates export 9a op-1.pem
openssl x509 -in op-1.pem -noout -fingerprint -sha256
```

The sha256 is the operator's `operator_cert_sha256` in the roster, and the
certificate goes to `lib.mkOperatorTrust`.

## Commands

### `roster validate`

Validates a manifest and prints the findings and the verdict on stdout. It needs
no node and writes no audit file. Exits non-zero on any error.

```sh
trust-ops roster validate --site-dir DIR
```

The path of a roster file may be given instead, as an argument;
`custodians.json` is then looked for beside it.

```text
warning W_NO_API_CA: no api_ca_pem: clients cannot pin the listener CA
roster ok (1 warnings)
```

### `roster export-operators`

Writes the operator export for the offline tool. It validates the roster first
and writes nothing from an invalid one. It refuses to overwrite `--out`. It
prints the path and the sha256 of the file, which the Tier 0 audit header
records.

```sh
trust-ops roster export-operators --site-dir DIR --out dus.json
```

Copy the file into the ceremony directory's `tier1/`.

### `node seal-status`

Reads `sys/seal-status` of one node: unauthenticated, read-only, not audited.

```sh
trust-ops node seal-status --site-dir DIR --node node-01
```

```text
initialized=true sealed=true progress=1/2 shares=3
```

### `cluster status`

```sh
trust-ops bao login --as alice --card-serial 1234 | trust-ops cluster status
```

```text
node                 sealed  role     version  raft
dus-node-01          no      leader   2.7.3    voter
dus-node-02          no      standby  2.7.3    voter
dus-node-03          no      standby  2.7.3    voter
autopilot: healthy, tolerates 1 failure(s)
audit devices: file-1, file-2
```

Reads every node of the roster, and through one of them the Raft members,
autopilot and the audit devices. The token on stdin is an operator's
([certificate login](../openbao-bootstrap/#retiring-the-root-token) of an admin
with `operator`). `--unauthenticated` prints the node table only, for a sealed
or broken cluster.

| Exit | Meaning                                                                                                                                                                                               |
| ---- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0    | Healthy                                                                                                                                                                                               |
| 2    | Something is wrong, one `PROBLEM` line each: a node unreachable or sealed, not one active node, a Raft voter missing or a member not in the roster, autopilot unhealthy, fewer than two audit devices |
| 1    | Could not check: no token, a refused token or a failed read                                                                                                                                           |

It looks at OpenBao only, not at the hosts, etcd, Patroni or SPIRE. A Raft node
id must be the node's name in the roster, as `trust.openbaoRoot.nodeId` is by
default. Nothing is written and no local audit file is made.

### `ceremony init`

The day-0 init (design 4.5, 12.7). The tool validates the roster, then asks the
server to initialise with **one share per custodian**, each wrapped server-side
to that custodian's PGP key, so the tool never sees a plaintext share. The root
token is wrapped to one custodian too.

```sh
trust-ops ceremony init --site-dir DIR --node node-01 \
  --actor op1 --out-dir artifacts \
  [--root-token-recipient op-2]
```

`--root-token-recipient` names the custodian whose key wraps the root token
(default: the first). `--out-dir` receives, each with mode 0600:

| File              | What                                             |
| ----------------- | ------------------------------------------------ |
| `<operator>.pgp`  | That custodian's wrapped share. Ciphertext only. |
| `root-token.pgp`  | The wrapped root token.                          |
| `MANIFEST.sha256` | The hash of every artifact.                      |

The files are created before the server is touched, so a full disk is found
while init is still possible: the artifacts are the only copy of the shares. The
command refuses a node that is already initialised, a custodian name that
collides with a reserved name (`root-token`, `MANIFEST`, `INIT-RESPONSE`), and a
response with the wrong number of shares or a share that looks like plaintext.
It prints each artifact's sha256 and path, the manifest path and the head hash
of the audit file.

Each holder checks their artifact by decrypting it with their card. That is the
step that binds an artifact to a person (the init response does not echo the
fingerprint).

### `unseal submit`

Submits **this operator's decrypted share**, read from stdin. It is never an
argument, so it stays out of the shell history and the process list.

```sh
gpg --decrypt artifacts/op-1.pgp | trust-ops unseal submit \
  --site-dir DIR --node node-01 --actor op-1
```

It prints `accepted: 1/2 shares, still sealed` or `accepted: unsealed`. Each
node unseals on its own: a three-node recovery runs the procedure once per node
(see [Operator unseal](operator-unseal.md)). The tool refuses input that is not
a plaintext share, and a failed attempt is audited as failed.

### `audit verify`

Re-derives the hash chain of an audit file.

```sh
trust-ops audit verify audit/dus-…-unseal.jsonl [--head HEX]
```

Without `--head` a truncated tail cannot be seen. Give the head hash the run
printed, or one a witness signed, to detect it.

## The audit file

Every command that changes a node writes one file for its run,
`<site>-<unix ms>-<pid>-<operation>.jsonl`, mode 0600 in a 0700 directory. It is
hash-chained (design 12.3). The header records the tool version, the site, the
transport (`vpn-direct`), the node, the identity kind (`none` or the
card/software kind), the sha256 of the roster and, with an identity, the
fingerprint of the client certificate. The entries record the action, target and
outcome. A share, a token or an artifact's content is never written, only
hashes.
