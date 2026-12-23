---
title: "Root of Trust: Operator Tooling"
linkTitle: "Operator tooling"
weight: 12
---

Part of the [Root of Trust](../) design. Section numbers are global across the
parts of this design.

## 12. Operator tooling (ceremony and unseal driver)

The Rust helper the roadmap calls for: one workspace, shipping an offline Tier 0
binary and an online Tier 1 binary (design 12.1), that drives the Tier 0 CA
ceremonies (design 4.1), the day-0 ceremony (design 4.5), the M-of-N operator unseal (design 11.5) and the key rotation
that turns a 1/1 seal into a Shamir quorum (design 8.3), and that records every
step in an auditable log. Shares are wrapped server-side by OpenBao's native
PGP support (design 12.7): the tool orchestrates and records the ceremony but
never holds plaintext share material. Its job is the part OpenBao cannot audit
itself: `sys/unseal` is unauthenticated while sealed and the audit devices only start after unseal, so
the helper's log is the attribution record for the whole sealed window (the
operator-unseal runbook; design 7.7). It is the operator-facing counterpart to
the automatic TPM path and the successor to the shell `trust-tpm-tools` unseal
helper the roadmap wants replaced.

### 12.1 Shareable core, two binaries, thin frontends

The implementation is split along two axes: a shared core so a GUI can be added
later without touching the logic that matters, and two binaries so the host that
holds CA keys has no network capability at all.

- `trust-ops-core` (lib) holds the **domain logic that needs no I/O
  framework**: the roster and its validation, the hash-chained audit writer and
  its sinks, secret types, Shamir, Argon2id/AEAD, the host-hardening module and
  the ceremony state machines. It is **frontend-agnostic** — no argv parsing, no
  `stdout`/`stderr`/TTY assumptions, no CLI framework.
- `trust-ops-card` (lib) talks to the cards' PIV applet over PC/SC in-process,
  so behaviour is identical on Linux and macOS and no `ykman` is found through
  `PATH`. The OpenPGP applet is reached through `gpg` and `scdaemon`, not here
  (design 12.7).
- `trust-ops-bao` (lib) is the OpenBao client and transports (rustls). It is
  linked **only** into the online binary.
- `trust-ops` (bin, online) is a thin **clap** adapter for the Tier 1 commands
  and runs on operator laptops (Linux and macOS, design 12.6). Every command
  lives in its own module (`commands/<group>/<command>.rs`, with an `Args`
  struct and a `run`); a group module only declares the subcommand enum and
  dispatches, and `main.rs` only parses and dispatches.
- `trust-ops-tier0` (bin, offline) is a thin clap adapter for the Tier 0 commands,
  built **without** any HTTP, TLS or SSH client code, and run only on the
  air-gapped ceremony host from the reproducibly built live ISO (design 7.6).
- `trust-ops-gui` (future, ratatui or other) is another frontend over the same
  core.

What makes the core GUI-shareable is its interface, not just its packaging: the
core exposes a **typed async API** plus a **structured event stream** (a sink or
channel of progress/result events). Frontends subscribe to the same events and
neither re-implements logic; core operations are cancellable and emit progress,
and prompts (PIN, passphrase, share paste) go through a `Prompter` trait so a
frontend owns the terminal and the core never assumes one. This is the split the
runbook already anticipates when it asks the helper to "parse the unseal
progress response, retry, and poll seal-status" — that behaviour lives in the
online side and is rendered by whichever frontend is attached.

**The tier boundary is files only.** CSRs, signed certificates, manifests and
audit logs cross between the tiers on removable media, never over a socket;
every transfer is recorded by file sha256 in both audit logs (design 12.3).
Tier 0 refuses to start unless the environment check passes (no network
interface up, no swap, ceremony ISO hash matches, core dumps and ptrace
disabled); `--degraded` bypasses it for testing and is described in design 12.6.

### 12.2 Subcommand surface

The clap groups (exact flags settled at implementation; the surface is pinned
here). **Tier 1 (`trust-ops`, online):**

- `ceremony init` — drive `init -pgp-keys` so the server wraps each share to
  its roster recipient (design 12.7). The init response carries no fingerprint
  echo, so the master binds artifacts to the roster by order, fails closed on
  count anomalies or plaintext-shaped fields, and the enrolment decryption
  check completes the binding: each holder opens their own artifact with
  their key (`bao-init-pgp` pins the protocol). The master then writes the
  per-operator ciphertext artifacts and the key-free manifest.
- `ceremony join` — form and verify the Raft peer ring.
- `ceremony rekey` — migrate a 1/1 seal to M-of-N via `rotate-keys` (the
  legacy `rekey` endpoint is removed in OpenBao 2.7.x; design 8.3, design
  12.7). Needs the existing quorum: each current holder submits their own
  share with the `-nonce` the master distributes, so no plaintext transits
  the master.
- `bao csr` / `bao import-signed` — generate the `pki-*` intermediate CSRs
  inside OpenBao (`intermediate/generate/internal`) and import the signed
  certificate (`intermediate/set-signed`); the CSR and the certificate travel
  to and from Tier 0 as files (design 4.1, design 12.10).
- `unseal submit` — the submit side: share into an mlocked buffer, VPN-direct
  HTTPS to the node's API listener, or to the operator listener with the
  operator's mTLS identity when that hardening is enabled (design 12.9),
  progress and polling.
- `enroll provision|check|import|verify|renew` — operator card enrolment
  (design 12.9): on-card key generation, attestation and the self-signed
  certificate, the post-init binding checks, and under the admin-CA hardening
  the CSR and the certificate import.
- `node-cert csr` — a TPM-generated key and a CSR per node (design 12.10).
- `audit tail|verify|push` and `roster show|validate|export-operators` — stream
  and re-derive the chained log, upload a finished log to a configured sink,
  validate the roster and the key-free artifact manifest, and export the
  operators' identities (name, fingerprint, card serial; no keys) for the
  offline disjointness check (design 12.5).

**Tier 0 (`trust-ops-tier0`, offline):**

- `ca init <root|transport|admin>` — generate the CA keypair in memory (page
  locking belongs to the host-hardening module; until it lands the host check
  refuses swap and core dumps), split it per that CA's roster entry, PGP-wrap
  each share to the holder's **Tier 0** key with `gpg` and stage it with `card
  write`; the root self-signs, a transport or admin CA emits a CSR for the
  root; optionally AEAD-encrypt the key
  first when the ceremony passphrase layer is enabled (design 4.1).
- `ca sign <name>` — reconstruct only the named CA's key (the root only for the
  annual CA and intermediate signing), verify the quorum and the artifact hash
  against the ticket, validate the CSR against the roster and policy, sign in
  process, zeroize (design 12.10).
- `card write` / `card read` / `card attest` — PIV data object staging, the
  **primary** path for all Tier 0 CA shares (design 4.1 Option A′, design 10):
  `write` imports the ciphertext into the Yubico-writable range and attests the
  object hash; `read` exports the object and decrypts it on-card with the
  holder's PIN into a zeroizing buffer, attesting the plaintext share hash.
  `card list` shows what a card holds without exporting anything: for each CA
  the manifest gives the holder, the object by tag and hash (empty, a share of
  this tool and of which CA and generation, or foreign data), the card's touch
  setting and PIN tries against the policy; `--also <object>` looks at one more.
  `list` and `attest` export nothing, so they are gated by `--env` alone: a dev
  `--degraded` run may inspect a root holder's card, while `write`, `read`
  and `clear` on it treat the root as prod.
  `card clear` empties an object: PIV, and `ykman`, have no delete, so it
  overwrites with nothing and reads back. It needs `--replace` for a share and
  `--replace-foreign` for anything else, and audits the hash of what was
  removed. Retiring a whole card is `ykman piv reset`, which the tool does not do.
  Verified before the first root ceremony: A17–A20 and A23 — the wrapping
  carries secrecy, the firmware object gating (A17/A18) hardens instead of
  guarding, and the on-card OpenPGP key's non-exportability and touch policy
  (A23, A18) carry the weight.
- `roster validate` — validate the global Tier 0 custody document against the
  Tier 1 exports, with the manifest pinned by sha256 and every input hash
  recorded in the audit header (design 12.5). Implemented.
- `env check` — the host environment check alone (design 12.6). Implemented.
- `audit verify` — as above.

### 12.3 Audit schema (a security property)

The log is append-only JSON lines, hash-chained: each line carries
`{ts, actor, action, target, outcome, progress?, detail?, prev_hash, line_hash}`
with `line_hash = sha256(prev_hash ‖ canonical(line))` (files 0600, directory
0700; a failed required sink poisons the log so a partial line is never
followed by a reused sequence number), so `audit verify`
detects edits, reordering and deletion; a truncated tail is detected only
against the externally recorded or card-signed head hash (`audit verify
--head`). `action` is a closed enum (`ceremony_start`, `init`, `join`,
`rekey`, `unseal_submit`, `seal_status`, `roster_change`, `roster_validate`,
`ca_init`, `ca_sign`,
`card_write`, `card_read`, `card_list`, `card_clear`, `enroll`, `node_cert`, `file_transfer`, `degraded`,
`error`).

**One file per ceremony**, `<ceremony-id>.jsonl`. Its header records the tool
version, the host-environment check result (including `DEGRADED`, design 12.6),
the roster hash and any KDF parameters; every entry for a call over the network
records the transport, the node and the client-certificate fingerprint. Plain
hashing proves order and edits but not authorship, so the head hash is signed
periodically with the officer's card (OpenPGP signature), which also binds the
log to a person. The Tier 0 and Tier 1 logs of one ceremony reference each other
by the sha256 of every file crossing the boundary (`file_transfer`).

Sinks are pluggable: the local file is always written, and a finished or
streaming log can additionally go to object storage with object lock or to
syslog (`audit push`; a failing sink never blocks a ceremony unless
`--require-sink` is set, in which case the tool refuses to start). Tier 0 has
no network, so its log leaves on removable media and is pushed later from a
Tier 1 host, which re-verifies the chain.

The log **never carries key material** — no share, no root token, no plaintext
U, and no artifact blobs (design 7.7). Ceremony records carry the
roster `fingerprint` and the artifact `sha256`; the init response carries no
echo (design 12.7), so the binding is confirmed the other way round — at
enrolment, when each holder decrypts their own artifact — rather than merely
claimed by the roster, while the rotate path echoes `pgp_fingerprints` for
the record (null when the rotation supplies no wrapping keys). That is what makes it safe to keep on-host and forward off-host, and it
is the record of every unseal event during the sealed window OpenBao cannot
attribute itself. The wrapped artifacts themselves are custody material: handed
to operators out of band, never committed and never placed on a node — the
runbook's "shares never live in git" rule extends to their ciphertext
(design 4.1). The operator stores the artifact on custody media of their
choice; without their YubiKey the stored copy decrypts to nothing — the
runbook's stacking rule applied to the file layer.

### 12.4 Secret handling

With native wrapping (design 12.7) the ceremony master handles **no plaintext
share or root token at all**: `init` and `rotate-keys` return ciphertext, and
the artifacts are sealed at birth. Plaintext exists only inside the OpenBao
process (init, unseal reconstruction) and inside the operator's own gpg/YubiKey
session (enrolment verification, unseal).

Where the tool still touches plaintext — `unseal submit`, and `ceremony rekey`
when the master relays submissions instead of the holders submitting directly —
the runbook rules apply in full: mlocked buffers only, zeroized on drop (the
roadmap's "mlock and zeroize"), read from stdin/pipes, never argv or shell
history. Persistence is only as per-recipient ciphertext handed off out of band
(design 4.1). With the optional ceremony passphrase layer (design 4.1) the
passphrase is read through the same no-echo, mlocked, zeroizing prompt, never
logged (the audit header records only the KDF parameters). The enforcement is
structural: secret types live in the core, and
the audit/event payload types are built so they cannot include them, so no
frontend can log a secret by accident.

### 12.5 Placement and inventory binding

The node-agnostic protocol — the ceremony drivers, the unseal submission and the
audit log — lives **upstream** under `pkgs/` as the Rust workspace the roadmap
wants: the first Rust crate in this repository. The roster and targets are
**downstream** site data, bound from the inventory manifest derivation
(`nix build .#<env>-<site>.inventory`; `lib.mkInventory` builds it from the
fleet) or read from a checked-out manifest file;
the tool does not care which. It fails closed when the roster is missing, holds
placeholder fingerprints or fails validation. Protocol upstream, roster
downstream. The manifest should be verified (signed commit or detached
signature) before use, especially when read from a checkout.

The roster contract is public data only — the same class as the `adminAccess`
SSH keys already committed per site. It is **two documents**, because the two
tiers have different scopes and different consumers:

- **Tier 0 custody document** (`tier0.json`, global; read only by
  `trust-ops-tier0`). There is one root for the whole root of trust, and the
  transport and optional admin CAs are per env, so one document covers all of
  them. A `custodians` pool defines each person once
  `{name, fingerprint, armored OpenPGP encryption-subkey public key,
  card_serial}`; the wrapping key is a **Tier 0** key, never a key that also
  wraps a Tier 1 unseal artifact. The `root` and every
  `envs.<env>.transport` / `envs.<env>.admin` record is
  `{threshold, passphrase_layer, holders[{name, piv_object?}]}`: CA records
  reference pool members by name, so the same people can serve several CAs with
  their own subset and threshold, and the PIV object is per CA (derived from
  the CA, with an optional per-holder override) because one card carries one
  object per share. `transport` is required per env, `admin`
  is optional (design 12.9). A **card policy** `{touch: off|on|fixed,
  min_pin_retries: 1..3}` states what a share card must be set to: on the
  `root` record for the root, on `envs.<env>` for that env's CAs (not on the
  CA records). The root and `prod` must declare one with touch `on` or
  `fixed`; `dev` and `stage` default to touch `off`, one retry. The OpenPGP
  applet always asks for the PIN, so the PIN part of the policy is how many
  tries must remain. The tool refuses a card weaker than the policy before it
  sends the card a PIN or a share (A18).
- **Tier 1 manifest** (per env and site; read by `trust-ops`): the OpenBao
  seal's custodian set (M-of-N, design 11.5) and the admins, each
  `{name, role, fingerprint, armored OpenPGP encryption-subkey public key,
  operator_cert_sha256, ssh_pub, card_serial}`, plus the nodes. It has no Tier 0
  section (a leftover one fails to parse).

Fingerprints are **unique** within a set — that is what makes
artifact-to-operator assignment deterministic given the server's ordered
fingerprint echo — and `roster validate` rejects duplicates, malformed or
non-hex entries. For Tier 0 it also rejects: a threshold below 3 for any CA; a
root threshold below any sub-CA's; a threshold above the holder count; a holder
that is not in the pool or is listed twice; a PIV object reused for another CA
on the same card; an env without a transport CA; and it warns on a custodian
who holds no share and when the surviving cards for a CA minus its threshold
fall below 1 (the re-share trigger). The whole document is validated whatever
env a run selects.

**Disjointness across the split.** The offline tool never sees the Tier 1
manifests, so each site's `roster export-operators` writes a version-1 export
of `{name, fingerprint, card_serial}` per operator, and `trust-ops-tier0
roster validate` rejects a person, fingerprint or card serial present in both
sets; the exports are the `*.json` files of the ceremony directory's `tier1/`
(nothing else may be in it). A ceremony that precedes every operator passes
`--no-tier1-exports`; it is audited and refused when exports exist. The other
way, `trust-ops-tier0 roster export-custodians` writes the custodians'
identities and the exceptions, committed as `custodians.json` beside the roster,
and `roster validate`, `roster export-operators` and `ceremony init` apply the
same rule to it (`--no-custodians` for a site with no Tier 0). That check catches
a mistake early; operators can edit the file, so the offline one remains the
control. An explicit `overlap_exceptions` entry with a
reason (in the Tier 0 document; small teams, design 10 item 7) allows one
person in both sets and raises an audit warning; a shared fingerprint or card
is rejected even then, because that person holds **two physical cards, one per
tier** (a card has one OpenPGP decryption key and the two tiers must not share
it). A per-CA `passphrase_layer` flag (default false) enables the optional
ceremony passphrase layer (design 4.1). The runbook's age/PIV binding stays
available as a secondary anchor, design 12.8.

**CA names.** `root_of_trust` names the trust domain, and a CA certificate's
subject is `CN=<root_of_trust> Root CA` for the root and
`CN=<root_of_trust> <env>-transport CA` (or `-admin`) for an env's CAs, so the
common name cannot be set per CA. An optional `ca_names`
`{organization, unit, country}` adds the parts of a subject a relying party
expects: `CN=..., OU=<unit>, O=<organization>, C=<country>`, encoded in the
order `C`, `O`, `OU`, `CN`. `country` is two upper-case letters, a `unit`
needs an `organization`, each value is at most 64 characters, and characters
that would need escaping in a distinguished name are refused. The parts go
into the root's subject and issuer, the env CAs' requests and the certificates
the root issues for them; a node's or an operator's subject stays the common
name alone, and its issuer is the CA's full name. `ca sign` accepts a CA
certificate only with exactly the subject the pinned document yields, so the
parts are fixed at the root ceremony: adding or changing them later makes the
CAs made before refuse to sign, and the CAs are made again.

**The ceremony directory is the repository.** Everything public a ceremony
leaves is written under `--ceremony-dir`, in one layout, so a downstream
repository can commit the directory and every member can check it:

```text
tier0.json  tier1/*.json                the pinned roster and the Tier 1 exports
ca/<label>/ca-record.json               the public record of a CA split
ca/root/ca.crt.pem                      the root certificate
ca/<label>/ca.csr.pem, ca.crt.pem       a sub-CA's request, and its certificate once signed
issued/<ticket id>/                     cert.crt.pem, ticket.json, request.csr.pem, chain.pem
audit/<run>.jsonl                       one hash-chained file per run
```

`ca init` writes `ca/<label>/`, which must not exist. `ca sign` finds the CA's
record and certificate there, uses them only when the audit files say a run made
them, and takes the hash of the approved ticket (`--ticket-sha256`). It writes
`issued/<ticket id>/`, which must not exist and whose id the audit must not have
seen (a ticket signs once), with the ticket and request it answered and the
chain a consumer needs (the certificate, its signer, the root). A sub-CA ticket
names the CA it is for (`for_ca`): the request in `ca/<for_ca>/` must carry the
key of that CA's record, and the certificate is also installed there as
`ca.crt.pem`, which must not exist yet. A wrapped share is **not** part of the
tree: the cards are the resting place of key material (design 4.1), a copy in
git history cannot be taken back, and the record already names each share's
hash. The tool keeps no copy off the cards. Audit entries name files
relative to the directory, so a log carries no host path. Each run's header
names the run before it (`prev_run`) and that run's last hash (`prev_run_head`),
so the files form one chain and a removed run shows. Records name the build
that made them (`dev` or `prod`), and a dev tree is never accepted by the
shipped binary.

`trust-ops-tier0 verify --ceremony-dir DIR [--manifest-sha256 HEX]
[--audit-head HEX]` checks such a
tree with no card, no PIN and no host gate, so any member can run it on a clone:
the roster against its pin and its own validation, every record against the
roster and against its certificate and request, every CA certificate against the
name the roster gives it and the root's signature, every issuance (request
against ticket hash, certificate against request key and subject, signature,
the signer's profile, the ticket's names and lifetime, the profile's extensions,
chain file to the root), path validation of every node and operator
certificate, and the audit files' chains and their linkage. It holds
the tree to the audit both ways: each CA, sub-CA certificate and issuance was
made by a logged run, and nothing a run made is gone unless a later run replaced
it. A chain cannot show that its end was cut off, so `verify` prints the head of
the newest run for the witnesses to record, and checks it with `--audit-head`.
It proves the tree agrees with itself and its log; that the ceremony happened as the log says is what
the witnesses are for.

**Provenance.** A ceremony reads its inputs from one `--ceremony-dir`:
`tier0.json`, `tier1/*.json` and `audit/`. The shipped Tier 0 binary refuses
to start without `--manifest-sha256` (the operators compare the printed hash
with the signed commit), without at least one export and without `--actor`
(every run with an actor writes its audit file; a dev build alone may run
`--degraded` without them); the audit
header records the sha256 of the document and of every export, and each input
is also recorded as a `file_transfer` entry (design 12.3). The verdict is the
`roster_validate` entry.

The Tier 1 inventory derivation inlines the armored pubs and, when the operator
listener is enabled, its details into the JSON manifest the tool consumes:
`{root_of_trust, site, env, threshold, operators[...], nodes[{name, ip, api_url,
operator_url}], api_ca_pem, targets{health}}`. Private material and wrapped
artifacts never enter the downstream repository (design 12.3).

### 12.6 Packaging and tests

Package with `buildRustPackage` and a pinned `cargoHash` (or vendored deps),
exposed as a flake package and in the dev shell (`cargo`, `rustc`, `clippy`,
`rustfmt`). Tests: `cargo test` in the core for the audit hash chain, the
ceremony state machine and roster parsing; a VM test that rewires the
downstream `dev-operator` simulator onto the tool's simulate mode to prove
init → join → unseal → audit end to end (new behaviour ships with a VM test);
and docs-lint for the citations above.

**Platforms.** The Tier 1 binary supports Linux and macOS operator laptops
(the repository's checks stay x86_64-linux only); the Tier 0 binary targets the
ceremony ISO. Hardening differs per OS and lives in one module: `mlock`
(RLIMIT_MEMLOCK limits on macOS), no core dumps (`setrlimit`), `PT_DENY_ATTACH`
on macOS, a swap check on Linux. PIV data objects on the cards are driven
in-process over PC/SC, not through `ykman`; the OpenPGP wrapping and decryption
of shares go through `gpg` (below). The `ssh` of the host is not used (design
12.9).

**Crypto choices.** CA keys, signing and CSR signature checks use AWS-LC
(`aws-lc-rs`: FIPS 140-3 validated, fuzzed, partly formally verified), not
pure-Rust curve crates, which have no comparable public audit. X.509 and
PKCS#10 DER structures come from the `x509-cert` and `der` types, PEM is read
by `rustls-pki-types`, and node and operator certificates are path-validated by
`rustls-webpki` (no CA certificate: it validates end entities only) both before
`ca sign` writes them and in `verify`. Neither brings in TLS. The output is
checked against `openssl` in a Nix interop check. Shares are wrapped
by `gpg`, the most scrutinised OpenPGP implementation, run as a subprocess with
a cleared environment, a fresh 0700 `GNUPGHOME` removed on every exit, no
dirmngr or key lookup, the plaintext on stdin and the ciphertext on stdout, and
the holder key pinned by fingerprint and limited to Curve25519 or P-384
encryption subkeys. The offline closure check bans network and TLS crates (the
tier boundary), not crypto crates.

**Host check.** `trust-ops-tier0` probes the Linux host before it trusts any
input: no network interface up (loopback excluded), no active swap, a zero
core-dump limit and Yama `ptrace_scope` of at least 2. A fact that cannot be
determined counts as a failure. The ceremony ISO hash check is not implemented
yet: the audit header records `iso: unchecked`.

**Degraded mode.** `--degraded` on Tier 0 bypasses the environment check for
testing only. It is refused when the inventory environment is prod, stamps
`DEGRADED` in the audit header and in every artifact and certificate the run
produces (an extension or OU, so verifiers can reject it), and is printed in
the transcript. CI uses a build-time `dev` feature with virtual cards.

The root belongs to no env, so `ca init --ca root` and `ca sign --ca root`
take no `--env`; every other command requires it. `ca sign --ca root` then
takes the env of the CA it signs from the ticket, which the manifest must
define; given `--env` as well, it must agree with the ticket.

A dev build refuses prod and the root's cards, but may run the root's own
ceremonies (`ca init --ca root`, `ca sign --ca root`) so a rehearsal needs no
ceremony host. Its root certificate is named `<root_of_trust> Root CA (DEV)`;
`ca sign` accepts exactly the name its own build makes, so the shipped binary
refuses a dev root and a dev build refuses a prod one. A dev root is not
trusted anywhere a prod root is pinned: it is a different key and a different
name.

### 12.7 Ceremony protocol, pinned to OpenBao 2.7.x

Behaviour probed against OpenBao 2.7.3 (single-node raft, Shamir seal), which
the core encodes:

- **Wrapping at init.** `init -key-shares=N -key-threshold=M -pgp-keys=f1..fN`
  (N armored public key files, in roster order) returns the shares **only as
  PGP ciphertext**: `unseal_keys_hex` entries are PKESK packets (old-format
  header byte `0xc1`; the exact length follows the recipient key size — 426
  hex chars on the first probe key, 776 on the RSA-2048 encryption-subkey
  test keys), `unseal_keys_b64` carries the same ciphertext base64-encoded,
  and `-root-token-pgp-key` wraps the root token the same way (base64, like
  the b64 field). Plaintext never leaves the server process. The init
  response carries **no** fingerprint echo — JSON and human output alike
  (re-probed 2026-12): artifact-to-operator binding is roster order plus the
  enrolment decryption check, pinned by `bao-init-pgp` as a 3×3 matrix
  (artifact *j* opens with operator *j*'s key only), and the master fails
  closed on count anomalies or plaintext-shaped fields. The response is
  validated (counts, base64) before any artifact is written; an unreadable
  response is preserved verbatim in a 0600 `INIT-RESPONSE.raw` and the node
  must be re-initialised, because the response is the only copy of the
  wrapped shares. A transport error or timeout after the request was sent
  (init has a 120 s timeout) is reported as "node may have initialised"; a
  4xx refusal removes the pre-created output files. Operator names may not
  collide with `root-token`, `MANIFEST` or `INIT-RESPONSE`. A decrypted share is
  66 hex chars and `sys/unseal` accepts exactly that raw content. (The
  `recovery_keys_*` fields belong to OpenBao's separate recovery feature —
  unused here, empty under a Shamir seal.)
- **Rotation.** `rotate-keys` replaces the removed `rekey` endpoint (2.7.3:
  `PUT /sys/rekey/init` → 405; design 8.3) and requires an authenticated
  client. It is nonce-based: `-init` returns
  `{nonce, pgp_fingerprints, verification_required, …}` (`pgp_fingerprints`
  echoes the rotation's wrapping keys and is null when none are supplied;
  `verification_required` defaults false — re-probed 2.7.3); every current holder
  then submits their own share via `rotate-keys -nonce …`, optionally directly
  from their own machine — the master distributes nonces, not shares. The
  completion response carries the new wrapped shares in the same format, plus
  a `verification_required`/`verification_nonce` pair and a `-verify` flag
  whose trigger the probe did not exercise (open item below; if it encodes a
  two-person confirmation it is a native hook for design 11.5's custodial
  rules).
- **Core backup.** `rotate-keys … -backup` stores wrapped copies of the shares
  in core (`-backup-retrieve` answers; payload shape unprobed). It is
  barrier-gated operational convenience, **not** a substitute for the offline
  3-of-5 escrow (design 4.5).
- **Consumption at unseal.** The operator decrypts their own artifact with
  their card (`gpg --decrypt`; PIN on the OpenPGP applet) and pipes the share
  into `unseal submit`; `sys/unseal` accepts the hex or the base64 form of the
  share plaintext on 2.7.3.
- **Enrolment constants.** A decrypted share is 66 hex chars on 2.7.3; an
  artifact is the 426-char PKESK hex above. Enrolment verification checks both
  shapes, so each operator confirms their own share without displaying it
  (design 11.5's two-person rule).

### 12.8 Open items

Whether FIDO2 attestation binds `actor` to the operator's YubiKey is open; the
async runtime (tokio) and the exact event-stream shape (callback trait vs
channel) are settled in the crate skeleton. mTLS on the operator listener is an
optional hardening with pinned operator certificates (design 12.9); the open
parts are the assumptions it rests on (A24, A25, A27) and the operator
certificate TTL (design 10). Tracked
as open items in design 10.

Added by the 2.7.3 probe (design 12.7): the `rotate-keys` verification trigger
(`verification_required` / `-verify`) and the `-backup-retrieve` payload shape;
the OpenPGP decryption key's touch policy (supported on YubiKey 4/5 via
`ykman openpgp keys set-touch`, now required at provisioning, A18) — verify
on the standardised model; double-wrapping to a PIV/age recipient is then only a
fallback for models without it; non-exportability of on-card OpenPGP keys
(A23, promoted from an open item); and the operator-unseal runbook's binding-section update to
OpenPGP-primary — including correcting its "age-plugin-yubikey FIDO2"
description, as that plugin binds a PIV/P-256 key, not FIDO2.

Added with the root-custody decision (design 10): the per-CA split thresholds
(proposed 8 holders, root 5-of-8, transport and admin 3-of-8 — open item 9 in
design 10) and the touch-gated signing-token import variant (assumption A21),
rejected by default in favour of RAM-only signing: importing would let the key
rest in a token between ceremonies.

CA shares on the custodians' cards (design 4.1 Option A′) are the **selected**
Tier 0 custody for all three offline CAs: the ceremony tool generates each
keypair in RAM (not yet page-locked: the host must
have no swap and no core dumps), splits it, PGP-wraps each share to the holder's Tier 0
key, stages the ciphertext on their card and reconstructs only on the
air-gapped signing machine at each ceremony — the recombined key never rests
anywhere (design 12.4). Card-held unseal artifacts remain a **contingency**.
The share cards are verified before the first root ceremony (A17–A20, A23): the
wrapping carries secrecy, so firmware object gating hardens instead of
guarding; persistence (A19) and longevity/spares (A22) stay load-bearing. The
same `card write|read|attest` commands serve CA shares and unseal artifacts;
only the payload differs.

### 12.9 Transport, operator identity and enrolment

**Transport.** Nodes accept SSH only from the bastion network with
`AllowTcpForwarding = false` (design 7.3), so `ssh -L`/`-J` are not available
and no custom relay runs on the bastions. The tool therefore reaches OpenBao by
**VPN-direct HTTPS** (rustls) to the node's API listener, or to the operator
listener when that optional hardening is enabled; the client keeps a
`Transport` trait as the seam, but only VPN-direct is implemented. TLS pins the
site CA PEM and the node name from the manifest: no trust-on-first-use, no
system store; the TLS stack is rustls with the aws-lc-rs provider (TLS 1.3 only,
post-quantum hybrid key exchange offered, used when the server's Go TLS stack
negotiates it). The software client identity (`--client-cert`/`--client-key`)
exists for development and tests; the card signer implements the same
`ClientIdentity` trait. The per-source firewall is split into `bastionSources` (SSH on 22
only) and `apiSources` (the API ports: Raft peers, plus the VPN operator
pools), so VPN pools reach OpenBao without being granted SSH.

**Sealed-window exposure (baseline).** While sealed, OpenBao answers only
`init`, `unseal`, `seal-status` and `health`; everything else needs a token. By
default the tool sends `init` and `unseal` to the ordinary :8200 listener, which
requires no client certificate and is reachable only from `apiSources`.

- `unseal` is safe to leave unauthenticated: the share is the credential. It
  travels only to a server authenticated by the pinned transport CA over TLS 1.3,
  and a caller without shares can only submit garbage or reset the progress, a
  nuisance during an attended ceremony that the tool's progress check shows.
- `init` is a race: whoever calls it first on an uninitialised node chooses the
  recipient keys and so receives the shares and the root token. The race is
  detected, not prevented. An "already initialized" refusal fails the ceremony,
  and the node is rebuilt and never reused; `enroll verify` additionally proves
  that the roster's holders can decrypt their own artifacts. The window is the
  attended init ceremony, and `sys/init` is refused for good afterwards.

**Operator listener (optional hardening, off by default).** A deployer who wants
a hardware-bound caller identity on the sealed endpoints enables a second
listener, on its own port, with `tls_require_and_verify_client_cert = true` and
`tls_client_ca_file` = the **pinned operator certificates** (the roster's
public PIV certificates, rendered into the node configuration). The server
certificate comes from the transport CA and is pinned by the client. The
existing :8200 listener is unchanged for nodes, SPIRE and CI, which authenticate
with transport-CA certificates; a single listener would have to trust both. The
client certificate is verified in the TLS handshake, so it works while OpenBao is
**sealed**, and the certificate fingerprint is logged by the tool and by node
journald. An operator change is a reviewed roster change plus a configuration
deploy and a listener reload; removing a stolen card from the roster revokes it
at the next deploy, with no CRL. Cert auth (post-unseal) is a separate layer and
is not reused for the sealed window. Verified by a host test (an
unauthenticated client is rejected while sealed, an enrolled card is accepted)
and assumptions A24 (trust-pool mechanism) and A27 (a pinned leaf is accepted,
an impostor with the same CN is refused).
The ordinary listener keeps working without a client certificate, so the tool
runs unchanged when the hardening is off. The module exposes it as
`trust.openbaoRoot.operatorListener` (`enable`, `port`, `clusterPort`,
`clientTrustFile`), and the manifest names it per node as `operator_url` next
to `api_url`: the tool uses `operator_url` when present and refuses to connect
without a client identity, and uses `api_url` otherwise. The trust pool is
rendered from the roster by `lib.mkOperatorTrust`, which refuses any certificate
that does not match its `operator_cert_sha256` pin.

**Next hardening: an admin CA (documented, not built).** A third offline CA,
signed by the root, 1 year, with the same Option A′ custody, signs the operator
PIV certificates. The listener, OpenBao cert auth and etcd/Patroni then trust
the CA instead of pinned leaves. It buys enrolment and renewal without a
configuration deploy on every node (a Tier 0 signing session instead) and a
dual-trust rollover. It costs one more CA key with a custodian quorum, a
threshold (proposed 3-of-8) and yearly renewal. Adopt it when operator churn or
node count makes the roster-and-deploy path a burden. The mechanism is the one
A24 already verifies; only the trust anchor changes from leaves to a CA.

**Client identity on the card.** PIV slot 9a holds a P-384 key generated
on-card with PIN and touch policies `ALWAYS`, plus the operator's certificate
(self-signed on the card, CN = person id, EKU `clientAuth`, validity 1 year,
design 7.2; signed by the admin CA instead under the next hardening). The tool
signs the TLS handshake with that key through the PIV applet over PC/SC (a
custom rustls signing key; no PKCS#11, no OpenSC), one connection per ceremony
so touch is prompted once. This is the **same** certificate used for OpenBao cert
auth after unseal, registered there as a pinned certificate.

**Enrolment.** One card ends up with three identities, all generated on-card:
the OpenPGP decryption key (share artifacts), the PIV 9a key and certificate
(mTLS and cert auth), and the FIDO2 `ed25519-sk` key (SSH, design 7.3).
Enrolment of a Tier 1 operator is complete only when all of the following pass,
in this order:

1. `enroll provision`: the holder sets PINs and a PIN-protected management key,
   generates the three keys with touch policies, has the card self-sign the
   slot 9a certificate (CN, EKU `clientAuth`), and the tool records the
   attestation evidence for each key.
2. `enroll check`: two approvers verify the attestation chains, the touch
   policies, that the certificate carries the attested 9a public key, and the
   person's identity.
3. A reviewed pull request adds the roster entry (public data only: the
   certificate, its fingerprint, the OpenPGP key) and the SSH key; CI and NixOS
   deploy it. Cert auth roles are applied by CI from the roster as pinned
   certificates with `allowed_common_names`; with the operator listener enabled,
   the same certificate joins its client trust pool.
4. `bao init` wraps the shares to the roster's OpenPGP keys (design 12.7), then
   `enroll verify` checks that the holder decrypts their own artifact, submits
   its share while sealed (over mTLS when the operator listener is enabled), and
   logs in by certificate after unseal.

Under the admin-CA hardening there is one more step between 2 and 3: the CSR
goes to Tier 0 on removable media, the admin CA signs it in a signing session
(design 12.10), and `enroll import` writes the certificate to slot 9a; the
roster then pins the CA, not the leaf.

A custodian added after day 0 needs a `rotate-keys` run to the new roster
(existing holders submit their shares), because artifacts are fixed at init; a
leaving custodian triggers the same run within 30 days. Admin-only enrolment
(certificate and SSH key) is a light roster change in the baseline and a light
ceremony under the admin-CA hardening. Renewal is yearly: the same key and a new
self-signed certificate replaced in the roster (a re-issued certificate under
the admin CA, whose rollover keeps the old and new CA both trusted for the
dual-trust window). Revocation is removal from the roster and the cert-auth role
at the next deploy; a stolen card in the sealed window is cut off the same way,
with no CRL. The remaining question, the certificate TTL, is open item 10 in
design 10.

### 12.10 CA inventory, custody and certificate issuance

**Offline CAs (two, plus one optional):** the root (10 years) and the Bao
transport CA (1 year, signed by the root). The admin CA (1 year, signed by the
root) exists only under the admin-CA hardening (design 12.9); the baseline has
no such key. **Online CAs (three):** `pki-infra`, `pki-operators` and
`pki-spire` intermediates, keys generated in OpenBao, CSRs signed by the root.
Signers: the root signs the transport CA, the admin CA (when present) and the
three intermediates (annual ceremony); the transport CA signs node server and
client certificates; the admin CA, when present, signs operator certificates
(otherwise the operators' certificates are self-signed and pinned).

**Custody.** Each offline CA uses Option A′ (design 4.1): its own split,
thresholds and PIV object per card. Proposed: eight Tier 0 custodians, root
5-of-8 (about one signing a year, ten-year impact), transport 3-of-8 (occasional
mid-year sessions for a replaced node) and, when present, admin 3-of-8 (a new
operator). The
Tier 0 custodians and the Tier 1 operators are disjoint sets (design 12.5):
a dead card is then recovered within its own tier (Tier 0 by a re-share, Tier 1
by `rotate-keys`), and a custodian quorum can forge neither an unseal share nor
SSH access. The optional ceremony passphrase layer (design 4.1) is recommended
for the 3-of-8 CAs, where the quorum is the thinnest.

**Signing session.** `ca sign` reconstructs only the CA it needs. Before
signing it validates the CSR against the roster and policy, **applying name
constraints, EKUs, TTL and the CA flag itself** and never trusting the
extensions the CSR requests. The person being enrolled may not be among the
custodians authorising their own certificate (automatic with disjoint sets).
Requests are batched into a pending-CSR queue to limit the sessions needed.
Yearly renewal re-signs the same CA key with a new certificate, so the shares
are unchanged and certificates issued earlier still chain; the key rotates only
on compromise or card end of life, through a re-share or dual-trust rollover.

**Node certificates.** Each node's listener/Raft server key and client key are
generated in its TPM (design 4.3); `node-cert csr` emits a CSR (SAN = node name,
EKU serverAuth and clientAuth) and the transport CA signs it on Tier 0. The
listener key is today a plain file delivered through `LoadCredential`; whether it
too becomes TPM-generated is open item 11 in design 10.
