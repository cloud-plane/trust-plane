---
title: "Root of Trust: Tier 0 CLI (trust-ops-tier0)"
linkTitle: "Tier 0 CLI"
weight: 10
---

Part of the [Tier 0 design](index.md). Section numbers are global across the
parts of the Root of Trust design.

`trust-ops-tier0` is the offline operator tool for the Tier 0 CAs: it creates a
CA key, splits it over the custodians' YubiKeys, and later reconstructs it in
RAM to sign one certificate. This page is the command reference and a
step-by-step walkthrough. The custody decision and the standing ceremony rules
are in [Tier 0 root CA ceremony](runbook.md) and design 4.1 and 7.6; the tool's
design is design 4.1.4. The online counterpart is the
[Tier 1 CLI](../../development/tier1-cli.md), which also defines the Tier 1
roster and its export. For a review of the code and its security measures see
the [audit guide](audit.md).

The binary never talks to a network. It runs on an air-gapped host, in a
directory that holds the pinned manifest, and writes an audit file for every
run. A run records hashes and fingerprints only: never a share, a PIN or key
material.

## The ceremony directory

Every command reads its inputs from one directory and writes everything public
into it, laid out the same way each time, so a run cannot name the wrong file
and the directory can be committed to a repository that members clone:

```text
tier0.json                      the Tier 0 custody manifest (pinned by hash)
tier1/*.json                    the Tier 1 operator exports, one per site, nothing else
ca/<label>/ca-record.json       the public record of a CA split (label: root, dev-transport, ...)
ca/root/ca.crt.pem              the root certificate
ca/<label>/ca.csr.pem           a transport or admin CA's request, until the root signs it
ca/<label>/ca.crt.pem           its certificate, once signed
issued/<ticket id>/             cert.crt.pem, ticket.json, request.csr.pem, chain.pem
audit/<run>.jsonl               one hash-chained file per run
```

`tier1/` holds exports only. The tool refuses a directory with a stray `*.json`
beside `tier0.json`, and names it. The exports are needed for the disjointness
check: no person, fingerprint or card serial may appear in both tiers. Before
any operator exists there is nothing to export: pass `--no-tier1-exports`, to
the ceremony commands and to `verify`. The audit header records it, and it is
refused when `tier1/` holds exports.

Everything under `ca/`, `issued/` and `audit/` is public: records, certificates,
requests and hashes. **No wrapped share is written there.** The cards are the
resting place of key material; a copy in git history cannot be taken back, and
each record already names the hash of every share. Audit entries name files
relative to the directory, so a log carries no host path.

### The manifest (`tier0.json`)

| Key                             | Meaning                                                                                                                                                                                                                                                                                                               |
| ------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `root_of_trust`                 | Free text naming the trust domain. It is in the audit header and in the CA names (`<root_of_trust> Root CA`, `<root_of_trust> <env>-<site>-transport CA`). Fixed at the root ceremony.                                                                                                                                |
| `ca_names`                      | Optional `organization`, `unit`, `country` for every CA subject (`CN=…,OU=…,O=…,C=…`). `country` is two upper-case letters, `unit` needs an `organization`, no value may contain `, + = " \ < > ; #`. Fixed at the root ceremony: adding or changing it later makes `ca sign` refuse the CA certificates made before. |
| `custodians`                    | Per person: `name`, `card_serial`, the OpenPGP `fingerprint` and the armored `public_key_armor` of the card's encryption subkey.                                                                                                                                                                                      |
| `root`                          | The root CA: `holders` (`name` and the `piv_object` each holds), `threshold`, `card_policy`.                                                                                                                                                                                                                          |
| `envs.<env>.admin`              | The same for an env's optional admin CA. The env's `card_policy` is beside it.                                                                                                                                                                                                                                        |
| `envs.<env>.sites.<site>`       | A site of the env (design 13): a lowercase DNS label of at most 24 characters, the `site` of its Tier 1 roster.                                                                                                                                                                                                       |
| `…sites.<site>.trust_domain`    | The site's SPIFFE trust domain, unique in the document.                                                                                                                                                                                                                                                               |
| `…sites.<site>.transport`       | The site's transport CA, recorded as `root` is.                                                                                                                                                                                                                                                                       |
| `…sites.<site>.piv_object`      | The PIV object of the transport CA's shares. A holder's own `piv_object` wins.                                                                                                                                                                                                                                        |
| `…sites.<site>.transport_names` | What the transport CA may certify: `dns_names` (every node name, each with its subdomains) and `ip_ranges` (`address/prefix`; absent, no address). Without it the root signs no transport CA.                                                                                                                         |
| `card_policy`                   | `touch` (`off`, `on`, `fixed`) and `min_pin_retries`. A card weaker than the policy is refused before any PIN is spent.                                                                                                                                                                                               |

The root's shares go to `5fc10d` and an admin CA's to `5fc111`–`5fc113` (dev,
stage, prod) of the retired PIV certificate objects. A site names the object of
its transport CA. Name another one if the card already uses it, for an old
S/MIME certificate for instance; `ca init` does not overwrite other data unless
told to. A card other than a YubiKey needs an AES management key before the
first ceremony, and only virtual ones have been tried
([Testing](../../development/testing.md)).

Validate it with `roster validate` before anything else. The manifest is
**pinned**: every command takes `--manifest-sha256`, the sha256 the operators
recorded from the signed commit, and refuses a file that differs.

```sh
sha256sum <ceremony-dir>/tier0.json
```

Changing anything in the manifest changes the pin.

## Options every command shares

| Option                   | Meaning                                                                                                                                             |
| ------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--ceremony-dir DIR`     | The directory above.                                                                                                                                |
| `--manifest-sha256 HEX`  | The pin. Required.                                                                                                                                  |
| `--actor NAME`           | Who runs it. Required: every such run writes `audit/<…>.jsonl`.                                                                                     |
| `--env dev\|stage\|prod` | The env of the run. Required by every command except the root CA ceremonies (`ca init --ca root`, `ca sign --ca root`): the root belongs to no env. |
| `--accept-clock-step`    | Run although the clock is behind the newest audit run. Recorded in the audit. Check the clock first.                                                |

The host must be fit: no network interface up, no swap, core dumps off (and
`kernel.core_pattern` not a pipe) and `kernel.yama.ptrace_scope` at 2 or more.
`env check` runs these checks alone. Each failed check is a refusal in the
shipped binary.

### Output

Results and log lines are kept apart. A result (a digest, a path, a verdict such
as `verify ok`) goes to stdout, so it can be piped or captured. Every other line
goes to stderr in one format: a fixed-width level tag, then the message. The
online `trust-ops` prints the same way: both tools use the `log` module of
`trust-ops-core`, which has no dependencies, so the offline binary still links
no logging stack.

```text
[ERROR] ca sign refused: 2 of 5 cards present, the quorum is 3
[WARN ] host usb-storage: loaded
[INFO ] phase: reading the cards
[INFO ] ykman -d 1 piv objects export 5fc10d -
```

`ERROR` is a refusal or a failure, `WARN` a problem the run goes on past, `INFO`
what the run is doing: the phases, what the operator must do (insert a card,
touch it) and the `ykman` command each card operation stands for. Every level is
always printed. The screen is the ceremony transcript, so what it holds does not
depend on a log setting. Colour is used only on a terminal and never when
`NO_COLOR` is set. The audit file is unchanged by any of this: it records the
facts, the log is the operator's screen.

## Commands

### `roster validate`

Validates the manifest and its disjointness from the Tier 1 exports. Prints
warnings (for example `W_NO_SPARE`, a CA with no spare holder) and exits
non-zero on errors.

```sh
trust-ops-tier0 roster validate --ceremony-dir DIR --env prod \
  --manifest-sha256 HEX --actor NAME
```

### `roster export-custodians`

Writes the custodians' names, fingerprints and card serials, and the overlap
exceptions, for the online tool to check a site's operators against. It needs no
card, no host gate and writes no audit file. It refuses a manifest that does not
match the pin or does not validate, and never overwrites `--out`.

```sh
trust-ops-tier0 roster export-custodians --ceremony-dir DIR \
  --manifest-sha256 HEX --out custodians.json
```

Commit the file to each site directory, beside `roster.json`. Export it again
when a custodian changes.

### `env check`

Runs the host checks alone, with no manifest.

```sh
trust-ops-tier0 env check --env prod
```

### `card list`

Shows what one card holds, without exporting anything: for each CA the manifest
gives that holder, the object by tag and hash (empty, a share of this tool and
of which CA and generation, or foreign data), the card's touch setting and PIN
tries against the policy. It flags `WRONG CA` and `POLICY` problems and does not
refuse. `--also OBJECT` looks at one more object.

```sh
trust-ops-tier0 card list --ceremony-dir DIR --env prod \
  --manifest-sha256 HEX --actor NAME --serial 40121570
```

### `card attest`

Prints the sha256 of one PIV object. With `--expect-sha256` it fails when the
hash differs (the expected value is a holder's `artifact_sha256` in
`ca-record.json`).

```sh
trust-ops-tier0 card attest … --serial 40121570 --object 5fc10d \
  --expect-sha256 HEX
```

### `card write`, `card read`, `card clear`

Low-level object commands, mostly for recovery and re-share (see the ceremony
page). `card write --file F` imports a file into a PIV object and reads it back.
`card read --out F` exports an object. `card clear` empties an object: PIV has
no delete, so it overwrites with nothing and reads back.

An occupied object is never overwritten silently. `--replace` is needed for a
trust-ops share and `--replace-foreign` for anything else; the replaced hash
goes into the audit file. The root holders' objects are gated as prod: a dev
build refuses `write`, `read` and `clear` on them.

### `ca init`

Generates a CA key in RAM, splits it (Shamir, per the manifest's threshold),
PGP-wraps each share to its holder's key, writes each wrapped share to the
holder's PIV object, reads it back and attests it, then writes the outputs.
Every card and object is checked first, its decryption key against the
manifest's; the key is generated only when all checks pass, and the shares are
combined again on trial before any is written. If writing a card, the outputs,
the record or the audit entry fails, the cards already written get their
previous content back and `ca/<label>/` is removed, so the command can be run
again.

The cards are asked for twice, once to check them and once to write them. In
both rounds the holders may come in any order: the tool lists who is still
missing and takes whichever card appears. Each request and prompt names the
holder.

```sh
trust-ops-tier0 ca init --ca root|transport|admin --ceremony-dir DIR \
  [--env ENV] [--site SITE] --manifest-sha256 HEX --actor NAME
```

`--site` goes with `--ca transport` only, and is required there: each site has
its own (design 13.6).

`DIR/ca/<label>/` must not exist. It receives:

| File             | What                                                                                                                                                   |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `ca-record.json` | The public record: build, set id, public key hash, threshold, each holder's object and the hash of the share written. Input to `ca sign` and `verify`. |
| `ca.crt.pem`     | The root's self-signed certificate (root only).                                                                                                        |
| `ca.csr.pem`     | The CA's certificate request (transport or admin): to be signed by the root.                                                                           |

### `ca sign`

Reads a quorum of shares from the cards, reconstructs the CA key in RAM
(zeroized after use; pages are not locked, the host check refuses swap and core
dumps instead), signs exactly one certificate and zeroizes. Each holder is asked
for the PIN, and for a touch when the policy says so.

```sh
trust-ops-tier0 ca sign --ca root|transport|admin --ceremony-dir DIR \
  [--env ENV] [--site SITE] --manifest-sha256 HEX --actor NAME \
  --csr REQUEST.csr.pem --ticket TICKET.json --ticket-sha256 HEX \
  --audit-head HEX
```

`--ticket-sha256` is the hash of the ticket the custodians approved, brought
apart from the ceremony directory (only a dev build's `--degraded` run may leave
it out). Before each card is asked for, the tool prints what is about to be
signed and the ticket's hash: a holder enters the PIN only if that is what was
approved.

`--audit-head` is the head the witnesses recorded after the last command (only a
dev build's `--degraded` run may leave it out). A tree whose runs were cut
short, removed or rewritten since is refused, and so is a clone that is behind:
without this, two clones would each add a run after the same one and fork the
audit chain. `verify` prints the head as `audit head HEX`. Every command that
writes a run moves it, a refused one included, so record it anew after each
command.

The CA's record and certificate are `DIR/ca/<label>/ca-record.json` and
`ca.crt.pem`. Both must be, byte for byte, what a logged run made, and so must
those of the root and of the CA being certified: `DIR/audit/` is required. The
certificate goes to `DIR/issued/<ticket id>/`, which must not exist: a ticket
signs once. It holds:

| File              | What                                                                 |
| ----------------- | -------------------------------------------------------------------- |
| `cert.crt.pem`    | The certificate.                                                     |
| `ticket.json`     | The ticket, as read.                                                 |
| `request.csr.pem` | The request it answers, as read.                                     |
| `chain.pem`       | The certificate, its signer, and the root: what a consumer is given. |

A `sub-ca` certificate (the root signing a transport or admin CA) is also
installed as `DIR/ca/<for_ca>/ca.crt.pem`, which must not exist yet. The CA
needs its certificate there before it can sign.

A node or operator certificate is path-validated before it is written. A ticket
naming a host or address outside its CA's name constraints, or a lifetime that
ends after the CA certificate, is refused before any card is asked for.

It carries critical name constraints (design 4.1). A transport CA may certify
the names and ranges of its site's `transport_names` only. An admin CA signs
operator certificates, which carry no network name, so it may certify none: no
DNS name, URI or address. For the same reason an `operator` ticket's
`subject_cn` has no `.`: OpenSSL would read it as a host name. A CA certificate
signed without them fails `verify`; sign the CA again.

**The ticket** authorises one certificate. It is a JSON file, and the CSR must
carry exactly what it says:

```json
{
  "id": "node-bao-1",
  "ca": "dev-site-a-transport",
  "env": "dev",
  "csr_sha256": "<sha256 of the CSR file exactly as given to --csr>",
  "profile": "node",
  "subject_cn": "bao-1",
  "san": ["bao-1.example.test", "10.0.0.1"],
  "ttl_days": 90
}
```

A `sub-ca` ticket also says which CA the certificate is for:
`"for_ca": "dev-site-a-transport"`.

| Field      | Rule                                                                                                                                                                                             |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `ca`       | The label of the signer: `root`, `<env>-<site>-transport`, `<env>-admin`.                                                                                                                        |
| `env`      | The env the certificate is for. A root run without `--env` takes the env from here, and the manifest must define it.                                                                             |
| `profile`  | `sub-ca` or `bao-intermediate` (signed by the root), `node` or `operator` (signed by a transport or admin CA). A CA signs its own profiles only.                                                 |
| `san`      | Node profile only, and required there.                                                                                                                                                           |
| `ttl_days` | At least 1, capped by the tool.                                                                                                                                                                  |
| `for_ca`   | `sub-ca` tickets only, and required there: `<env>-<site>-transport` or `<env>-admin`. The subject must be `<root_of_trust> <for_ca> CA`, and the request must carry the key of that CA's record. |
| `site`     | `bao-intermediate` tickets only, and required there: a site of the env. The subject must be `<root_of_trust> <env>-<site>-pki-spire CA`.                                                         |

The tool also checks that the CA certificate carries the exact subject `ca init`
gave (including `ca_names`), that the record matches the manifest, that the CSR
proves possession of its key, and that its subject is the one the ticket names.
A sub-CA or intermediate request must carry the manifest's `ca_names`.

#### The OpenBao intermediates

Each site's OpenBao generates the key of its `pki-spire`; only the request
leaves (design 4.1). With the request on removable media, the root signs it:

```json
{
  "id": "pki-spire-site-a-2027",
  "ca": "root",
  "env": "prod",
  "csr_sha256": "<sha256 of the CSR file>",
  "profile": "bao-intermediate",
  "site": "site-a",
  "subject_cn": "example prod-site-a-pki-spire CA",
  "ttl_days": 365
}
```

`issued/<ticket id>/cert.crt.pem` is what `pki-spire/intermediate/set-signed`
takes, without the root's certificate (design 13.2). The name constraints are
critical and come from the manifest, never from the ticket: the DNS name of the
site's trust domain and no IP address, with `pathLen` 1. URI names are not
constrained, because `rustls` verifiers would reject every SVID; sites are kept
apart by their trust bundles (design 13.2).

The root's own `pathLen` is 2, for `pki-spire` and the CA SPIRE makes below it.
A root made with `pathLen` 1 cannot issue a working SPIFFE identity and has to
be made again.

### `verify`

Checks a ceremony directory as a member finds it in a clone of the repository.
It needs no card, no PIN, no host gate and no `--env`, and writes no audit file.

```sh
trust-ops-tier0 verify --ceremony-dir DIR [--manifest-sha256 HEX] [--audit-head HEX]
```

It checks that the pieces agree:

- the manifest against its pin (without `--manifest-sha256` it says so) and its
  own validation, with the Tier 1 exports;
- every CA record against the manifest, and against that CA's certificate and
  request (same key, same hashes, exact subject, signed by the root);
- every `issued/<id>/`: the request against the hash in the ticket, the
  certificate against the request's key and the ticket's subject, its signature,
  the profile its signer may issue, the ticket's names and lifetime, the
  profile's extensions, and the chain file (certificate, signer, root, and
  nothing else);
- every node and operator certificate as a TLS peer would check it (RFC 5280
  path validation by `rustls-webpki`, as of the start of its validity): within
  its CA's name constraints and path lengths, with a usable extended key usage;
- the audit files: each hash chain intact, and the runs linked through each
  header's `prev_run` and `prev_run_head`, so a removed or altered run shows;
- the audit against the tree, both ways: every CA, sub-CA certificate and
  issuance was made by a logged run, and what a run made is still there, unless
  a later run replaced it (the CA made again, its certificate signed again). A
  sub-CA certificate is the one the newest `ca sign` for it made: an earlier one
  put back is refused, by `ca sign` too. A CA of the manifest that was never
  made is a note, not an error;
- with `--audit-head`, the hash the newest run ends in.

The chain cannot show that its own end was cut off. `verify` prints the head
(`audit head HEX`): record it, with the manifest pin, once the last command of a
ceremony has run, and give it back with `--audit-head`. Without it `verify` says
so. A command run afterwards moves the head.

It proves the tree agrees with itself and with its log. That the ceremony
happened as the log says is what the witnesses are for. A tree made by a dev
build is refused by the shipped binary.

## Walkthrough: from an empty directory to a node certificate

The example is one env (`prod`) with one site (`site-a`): a root and a transport
CA. Every step runs on the ceremony host, with the roles of the ceremony page
present.

1. **Prepare the directory.** Put `tier0.json` and the Tier 1 exports in the
   layout above. `mkdir -p DIR/tier1 DIR/audit`. Compute the pin and compare it
   with the signed commit:

   ```sh
   sha256sum DIR/tier0.json
   ```

2. **Check the host and the roster.**

   ```sh
   trust-ops-tier0 env check --env prod
   trust-ops-tier0 roster validate --ceremony-dir DIR --env prod \
     --manifest-sha256 PIN --actor officer
   ```

   Fix every error. Read every warning.

3. **Look at the cards.** For each custodian's card, one at a time:

   ```sh
   trust-ops-tier0 card list --ceremony-dir DIR --env prod \
     --manifest-sha256 PIN --actor officer --serial SERIAL
   ```

   The objects the manifest names must be `empty`. Foreign data needs a
   decision: `card clear --replace-foreign`, or a different object in the
   manifest.

4. **Create the root.** No `--env`:

   ```sh
   trust-ops-tier0 ca init --ca root --ceremony-dir DIR \
     --manifest-sha256 PIN --actor officer
   ```

   Each holder inserts their card when asked, in any order, and the PIV
   management key is entered for it (no PIN). Record the printed
   `public key sha256` in the transcript. The root certificate and record are
   now `DIR/ca/root/ca.crt.pem` and `DIR/ca/root/ca-record.json`.

5. **Create the transport CA.**

   ```sh
   trust-ops-tier0 ca init --ca transport --ceremony-dir DIR --env prod --site site-a \
     --manifest-sha256 PIN --actor officer
   ```

   This leaves `DIR/ca/prod-site-a-transport/ca.csr.pem` and its record. The CA
   has no certificate yet.

6. **Have the root sign the transport CA.** Write the ticket, with the hash of
   the CSR exactly as given to `--csr`:

   ```sh
   sha256sum DIR/ca/prod-site-a-transport/ca.csr.pem
   ```

   ```json
   {
     "id": "transport-ca",
     "ca": "root",
     "env": "prod",
     "csr_sha256": "<the hash>",
     "profile": "sub-ca",
     "subject_cn": "<root_of_trust> prod-site-a-transport CA",
     "san": [],
     "ttl_days": 365,
     "for_ca": "prod-site-a-transport"
   }
   ```

   `HEAD` is the head of the `ca init` run above: run `verify`, have the
   witnesses record its `audit head`, and give that.

   ```sh
   trust-ops-tier0 ca sign --ca root --ceremony-dir DIR \
     --manifest-sha256 PIN --actor officer \
     --csr DIR/ca/prod-site-a-transport/ca.csr.pem --ticket transport-ca.ticket.json \
     --ticket-sha256 APPROVED --audit-head HEAD
   ```

   The certificate is `DIR/issued/transport-ca/cert.crt.pem`, and also the
   transport CA's own, `DIR/ca/prod-site-a-transport/ca.crt.pem`. Verify the
   chain with openssl before anyone leaves:

   ```sh
   openssl verify -CAfile DIR/ca/root/ca.crt.pem DIR/ca/prod-site-a-transport/ca.crt.pem
   ```

7. **Sign a node certificate.** The node makes its own key and request elsewhere
   (the key never reaches this host):

   ```sh
   openssl ecparam -name secp384r1 -genkey -noout -out node.key
   openssl req -new -key node.key -subj "/CN=bao-1" -out node.csr
   ```

   Write the node ticket (`ca` is the transport CA's label, `profile` is `node`,
   with `san` and `ttl_days`), then:

   ```sh
   trust-ops-tier0 ca sign --ca transport --ceremony-dir DIR --env prod --site site-a \
     --manifest-sha256 PIN --actor officer \
     --csr node.csr --ticket node.ticket.json --ticket-sha256 APPROVED \
     --audit-head HEAD
   ```

   The certificate is `DIR/issued/node-bao-1/cert.crt.pem`, and
   `DIR/issued/node-bao-1/chain.pem` is what the node is given: its certificate,
   the transport CA's, the root's.

8. **Close the ceremony.** `card list` each card again and compare with the
   hashes in the records. Run `verify` on the directory:

   ```sh
   trust-ops-tier0 verify --ceremony-dir DIR --manifest-sha256 PIN
   ```

   The last line is `audit head HEX`. The witnesses record it, and it is signed
   like the manifest pin.

   Commit `DIR` to the ceremony repository (see below). The cards go back into
   custody.

## The ceremony directory as a repository

`DIR` is meant to be the working tree of a repository that the members clone:
the roster and what the ceremonies made from it, in one place.

- **Commit** everything in it: `tier0.json`, `tier1/`, `ca/`, `issued/`,
  `audit/`. All of it is public.
- **Never put in it** a wrapped share, a PIN, or anything else that came off a
  card. Ceremony and TLS material that is secret lives under `/var/lib/trust` on
  the hosts, not here.
- **One commit per ceremony**, reviewed against the transcript. A roster change
  is its own commit, before the ceremony that uses it: its sha256 is the pin.
- **Members check a clone** with
  `verify --manifest-sha256 <the signed pin> --audit-head <the recorded head>`.
  Every issued certificate can then be checked with
  `openssl verify -CAfile ca/root/ca.crt.pem -untrusted <chain.pem> <cert.crt.pem>`.
- **Append only.** `ca init` and `ca sign` refuse to overwrite `ca/<label>/` and
  `issued/<id>/`. A renewal is a new ticket id; replacing a CA certificate means
  removing the old one deliberately, in a commit that says why.
- **One ceremony at a time.** Commands run from one clone, brought up to date
  first. No two ceremonies run in parallel. `ca sign` holds a clone to the
  recorded head; `ca init` and the `card` commands do not check it.
- **Run `verify` in CI** on every change to the repository, so that a forked or
  inconsistent tree does not reach the main branch.
- **A dev tree is not a prod tree.** A rehearsal directory is made by a dev
  build, its records say so, and the shipped `verify` refuses it. Keep
  rehearsals out of the ceremony repository.

## Discarding a forked ceremony

Two clones that each ran a command from the same head, merged, leave an audit
chain with two branches. `verify` and `ca sign` refuse it with
`or two ran at once`. The two branches cannot be joined: one is discarded.

1. Stop. Sign nothing from the merged tree.
2. Choose the side to keep, normally the one whose certificates are already in
   use.
3. Preserve the other side as evidence before removing it: tag its last commit
   (`discarded/<date>`), and have the witnesses record its `audit head` and why
   it was discarded.
4. Return the main branch to the kept side. If the merge is not pushed, reset
   it; otherwise `git revert -m N <merge>`, where `N` is the parent to keep.
5. Run `verify --audit-head` with the recorded head of the kept side.
6. Check the cards with `card list` against the records in `ca/`. If the
   discarded side ran `ca init`, the cards it wrote still hold its shares: where
   they replaced shares of a kept CA, that CA needs `ca init --replace`, which
   makes a new key.
7. Repeat the discarded operations on the kept clone, one at a time, under new
   ticket ids.

Discarding removes the log of those operations from the main branch, not their
effect. **Every certificate signed on the discarded side stays valid** until it
expires, a sub-CA's included. The tag is the only record of them, so do not
delete it.

## Rehearsal with a dev build

A build with the `dev` Cargo feature adds `--degraded` (bypass the host check),
and a threshold floor of 1, for tests and rehearsal. It is never shipped.

```sh
nix develop -c cargo run --bin trust-ops-tier0 --features dev -- <command> … --degraded
```

A dev build:

- refuses `--env prod`;
- may run the root's own ceremonies (`ca init --ca root`, `ca sign --ca root`),
  and names its root certificate `<root_of_trust> Root CA (DEV)`. The shipped
  `ca sign` accepts only the name its own build makes, so a dev root is refused
  by the shipped binary, and the other way round;
- refuses `card write`, `card read` and `card clear` on a root holder's objects
  (the root counts as prod); `card list` and `card attest` are allowed;
- marks `DEGRADED` in the audit header of the run.

Do not use a dev build on cards that hold real shares. Its `--degraded` run on
the root holder's card writes a rehearsal share into the same object a prod root
uses.

## Errors you will meet

| Message                                            | Cause and fix                                                                                                                        |
| -------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `no Tier 1 exports in …/tier1`                     | Move the exports into `tier1/`, or `--no-tier1-exports` if no operator exists yet.                                                   |
| `--no-tier1-exports is refused`                    | `tier1/` holds exports. Drop the flag: they are checked.                                                                             |
| `the host is not a ceremony host`                  | A host check failed. Fix it (network down, `sysctl kernel.yama.ptrace_scope=2`), or use a dev build with `--degraded` for rehearsal. |
| `--env is required`                                | The command needs an env; only the root ceremonies do not.                                                                           |
| `a dev build refuses prod` / `refuses the root CA` | A dev build, by design. Use the shipped binary on a ceremony host.                                                                   |
| `the certificate's subject is …, not …`            | The CA certificate was made before `ca_names` or `root_of_trust` changed, or by the other build. Make the CA again.                  |
| `… a ticket signs once`                            | `issued/<id>/` exists, or the audit says the id signed before. Use a new ticket id.                                                  |
| `--ticket-sha256 is required` / `not the approved` | Give the hash of the approved ticket. A different hash means a different ticket: stop.                                               |
| `does not agree with its audit`                    | `ca sign` found a record or certificate no logged run made, or a changed `audit/`. Restore from the repository.                      |
| `the clock is not set` / `behind the newest run`   | Set the host clock. `--accept-clock-step` only when the earlier run's clock was the wrong one.                                       |
| `… was made by a dev build`                        | A dev tree under the shipped binary, or the other way round. Rehearsals and ceremonies do not share a directory.                     |
| `a run between them was removed or altered`        | `verify` found a hole in the audit chain: a file under `audit/` is missing or changed.                                               |
| `no successful ca sign` / `ca init` `in audit/`    | A file of the tree that no logged run made: it did not come from the tool, or its run's audit file is gone.                          |
| `… is missing: audit/ says …`                      | A run made it and it was removed. Restore it from the repository.                                                                    |
| `another run is using …/audit`                     | One command at a time per ceremony directory. Let the other end.                                                                     |
| `or two ran at once`                               | Two clones each added a run and were merged. See [Discarding a forked ceremony](#discarding-a-forked-ceremony).                      |
| `--audit-head is required`                         | Give the head the witnesses recorded after the last command.                                                                         |
| `is not the recorded head`                         | The clone is behind, the newest run was cut short or removed, or a command ran after the head was recorded.                          |
| manifest hash mismatch                             | `tier0.json` differs from the pin. Compare with the signed commit.                                                                   |

The audit files in `DIR/audit/` record what each run did before it stopped.
