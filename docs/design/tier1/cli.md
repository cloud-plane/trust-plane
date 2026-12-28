---
title: "Root of Trust: Operator Tooling"
linkTitle: "Operator tooling"
weight: 8
---

Part of the [Tier 1 design](index.md). Section numbers are global across the
parts of the Root of Trust design.

## 12. Operator tooling (ceremony and unseal driver)

The Rust helper the roadmap calls for: one workspace, shipping an offline Tier 0
binary and an online Tier 1 binary (design 12.1), that drives the Tier 0 CA
ceremonies (design 4.1), the day-0 ceremony (design 4.5), the M-of-N operator
unseal (design 11.5) and the key rotation that turns a 1/1 seal into a Shamir
quorum (design 8.3), and that records every step in an auditable log. Shares are
wrapped server-side by OpenBao's native PGP support (design 12.7): the tool
orchestrates and records the ceremony but never holds plaintext share material.
Its job is the part OpenBao cannot audit itself: `sys/unseal` is unauthenticated
while sealed and the audit devices only start after unseal, so the helper's log
is the attribution record for the whole sealed window (the operator-unseal
runbook; design 7.7). It is the operator-facing counterpart to the automatic TPM
path and the successor to the shell `trust-tpm-tools` unseal helper the roadmap
wants replaced.

### 12.1 Shareable core, two binaries, thin frontends

The implementation is split along two axes: a shared core so a GUI can be added
later without touching the logic that matters, and two binaries so the host that
holds CA keys has no network capability at all.

- `trust-ops-core` (lib) holds the **domain logic that needs no I/O framework**:
  the roster and its validation, the hash-chained audit writer and its sinks,
  secret types, Shamir, Argon2id/AEAD, the host-hardening module and the
  ceremony state machines. It is **frontend-agnostic** — no argv parsing, no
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
- `trust-ops-tier0` (bin, offline) is a thin clap adapter for the Tier 0
  commands, built **without** any HTTP, TLS or SSH client code, and run only on
  the air-gapped ceremony host from the reproducibly built live ISO (design
  4.1.4).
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
every transfer is recorded by file sha256 in both audit logs (design 12.3). Tier
0 refuses to start unless the environment check passes (no network interface up,
no swap, ceremony ISO hash matches, core dumps and ptrace disabled);
`--degraded` bypasses it for testing and is described in design 4.1.5.

### 12.2 Subcommand surface

The clap groups (exact flags settled at implementation; the surface is pinned
here). **Tier 1 (`trust-ops`, online):**

- `ceremony init` — drive `init -pgp-keys` so the server wraps each share to its
  roster recipient (design 12.7). The init response carries no fingerprint echo,
  so the master binds artifacts to the roster by order, fails closed on count
  anomalies or plaintext-shaped fields, and the enrolment decryption check
  completes the binding: each holder opens their own artifact with their key
  (`bao-init-pgp` pins the protocol). The master then writes the per-operator
  ciphertext artifacts and the key-free manifest.
- `ceremony join` — form and verify the Raft peer ring.
- `ceremony rekey` — migrate a 1/1 seal to M-of-N via `rotate-keys` (the legacy
  `rekey` endpoint is removed in OpenBao 2.7.x; design 8.3, design 12.7). Needs
  the existing quorum: each current holder submits their own share with the
  `-nonce` the master distributes, so no plaintext transits the master.
- `bao csr` / `bao import-signed` — generate the `pki-*` intermediate CSRs
  inside OpenBao (`intermediate/generate/internal`) and import the signed
  certificate (`intermediate/set-signed`); the CSR and the certificate travel to
  and from Tier 0 as files (design 4.1, design 4.1.1).
- `unseal submit` — the submit side: share into an mlocked buffer, VPN-direct
  HTTPS to the node's API listener, or to the operator listener with the
  operator's mTLS identity when that hardening is enabled (design 12.9),
  progress and polling.
- `enroll provision|check|import|verify|renew` — operator card enrolment (design
  12.9): on-card key generation, attestation and the self-signed certificate,
  the post-init binding checks, and under the admin-CA hardening the CSR and the
  certificate import.
- `node-cert csr` — a TPM-generated key and a CSR per node (design 12.10).
- `audit tail|verify|push` and `roster show|validate|export-operators` — stream
  and re-derive the chained log, upload a finished log to a configured sink,
  validate the roster and the key-free artifact manifest, and export the
  operators' identities (name, fingerprint, card serial; no keys) for the
  offline disjointness check (design 4.1.3).

**Tier 0 (`trust-ops-tier0`, offline):** see
[Tier 0 ceremonies](../tier0/ceremonies.md).

### 12.3 Audit schema (a security property)

The log is append-only JSON lines, hash-chained: each line carries
`{ts, actor, action, target, outcome, progress?, detail?, prev_hash, line_hash}`
with `line_hash = sha256(prev_hash ‖ canonical(line))` (files 0600, directory
0700; a failed required sink poisons the log so a partial line is never followed
by a reused sequence number), so `audit verify` detects edits, reordering and
deletion; a truncated tail is detected only against the externally recorded or
card-signed head hash (`audit verify --head`). `action` is a closed enum
(`ceremony_start`, `init`, `join`, `rekey`, `unseal_submit`, `seal_status`,
`roster_change`, `roster_validate`, `ca_init`, `ca_sign`, `card_write`,
`card_read`, `card_list`, `card_clear`, `enroll`, `node_cert`, `file_transfer`,
`degraded`, `error`).

**One file per ceremony**, `<ceremony-id>.jsonl`. Its header records the tool
version, the host-environment check result (including `DEGRADED`, design 4.1.5),
the roster hash and any KDF parameters; every entry for a call over the network
records the transport, the node and the client-certificate fingerprint. Plain
hashing proves order and edits but not authorship, so the head hash is signed
periodically with the officer's card (OpenPGP signature), which also binds the
log to a person. The Tier 0 and Tier 1 logs of one ceremony reference each other
by the sha256 of every file crossing the boundary (`file_transfer`).

Sinks are pluggable: the local file is always written, and a finished or
streaming log can additionally go to object storage with object lock or to
syslog (`audit push`; a failing sink never blocks a ceremony unless
`--require-sink` is set, in which case the tool refuses to start). Tier 0 has no
network, so its log leaves on removable media and is pushed later from a Tier 1
host, which re-verifies the chain.

The log **never carries key material** — no share, no root token, no plaintext
U, and no artifact blobs (design 7.7). Ceremony records carry the roster
`fingerprint` and the artifact `sha256`; the init response carries no echo
(design 12.7), so the binding is confirmed the other way round — at enrolment,
when each holder decrypts their own artifact — rather than merely claimed by the
roster, while the rotate path echoes `pgp_fingerprints` for the record (null
when the rotation supplies no wrapping keys). That is what makes it safe to keep
on-host and forward off-host, and it is the record of every unseal event during
the sealed window OpenBao cannot attribute itself. The wrapped artifacts
themselves are custody material: handed to operators out of band, never
committed and never placed on a node — the runbook's "shares never live in git"
rule extends to their ciphertext (design 4.1). The operator stores the artifact
on custody media of their choice; without their YubiKey the stored copy decrypts
to nothing — the runbook's stacking rule applied to the file layer.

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
structural: secret types live in the core, and the audit/event payload types are
built so they cannot include them, so no frontend can log a secret by accident.

### 12.5 Placement and inventory binding

The node-agnostic protocol — the ceremony drivers, the unseal submission and the
audit log — lives **upstream** under `pkgs/` as the Rust workspace the roadmap
wants: the first Rust crate in this repository. The roster and targets are
**downstream** site data, bound from the inventory manifest derivation
(`nix build .#<env>-<site>.inventory`; `lib.mkInventory` builds it from the
fleet) or read from a checked-out manifest file; the tool does not care which.
It fails closed when the roster is missing, holds placeholder fingerprints or
fails validation. Protocol upstream, roster downstream. The manifest should be
verified (signed commit or detached signature) before use, especially when read
from a checkout.

The roster contract is public data only — the same class as the `adminAccess`
SSH keys already committed per site. It is **two documents**, because the two
tiers have different scopes and different consumers:

- **Tier 0 custody document** (`tier0.json`, global; read only by
  `trust-ops-tier0`): [custodians and the manifest](../tier0/people.md).
- **Tier 1 manifest** (per env and site; read by `trust-ops`): the OpenBao
  seal's custodian set (M-of-N, design 11.5) and the admins, each
  `{name, role, fingerprint, armored OpenPGP encryption-subkey public key, operator_cert_sha256, ssh_pub, card_serial}`,
  plus the nodes. It has no Tier 0 section (a leftover one fails to parse).

Fingerprints are **unique** within a set, and `roster validate` rejects
duplicates, malformed or non-hex entries.

**Disjointness across the split.** No person is in both tiers:
[custodians and the manifest](../tier0/people.md).

The Tier 0 ceremony directory, `verify` and the provenance of a ceremony's
inputs are [Tier 0 ceremonies](../tier0/ceremonies.md).

The Tier 1 inventory derivation inlines the armored pubs and, when the operator
listener is enabled, its details into the JSON manifest the tool consumes:
`{root_of_trust, site, env, threshold, operators[...], nodes[{name, ip, api_url, operator_url}], api_ca_pem, targets{health}}`.
Private material and wrapped artifacts never enter the downstream repository
(design 12.3).

### 12.6 Packaging and tests

Package with `buildRustPackage` and a pinned `cargoHash` (or vendored deps),
exposed as a flake package and in the dev shell (`cargo`, `rustc`, `clippy`,
`rustfmt`). Tests: `cargo test` in the core for the audit hash chain, the
ceremony state machine and roster parsing; a VM test that rewires the downstream
`dev-operator` simulator onto the tool's simulate mode to prove init → join →
unseal → audit end to end (new behaviour ships with a VM test); and docs-lint
for the citations above.

**Platforms.** The Tier 1 binary supports Linux and macOS operator laptops (the
repository's checks stay x86_64-linux only); the Tier 0 binary targets the
ceremony ISO. Hardening differs per OS and lives in one module: `mlock`
(RLIMIT_MEMLOCK limits on macOS), no core dumps (`setrlimit`), `PT_DENY_ATTACH`
on macOS, a swap check on Linux. PIV data objects on the cards are driven
in-process over PC/SC, not through `ykman`; the OpenPGP wrapping and decryption
of shares go through `gpg` (below). The `ssh` of the host is not used (design
12.9).

The Tier 0 binary's crypto choices, host check, degraded mode and dev builds are
the [Tier 0 ceremony host](../tier0/host.md).

### 12.7 Ceremony protocol, pinned to OpenBao 2.7.x

Behaviour probed against OpenBao 2.7.3 (single-node raft, Shamir seal), which
the core encodes:

- **Wrapping at init.** `init -key-shares=N -key-threshold=M -pgp-keys=f1..fN`
  (N armored public key files, in roster order) returns the shares **only as PGP
  ciphertext**: `unseal_keys_hex` entries are PKESK packets (old-format header
  byte `0xc1`; the exact length follows the recipient key size — 426 hex chars
  on the first probe key, 776 on the RSA-2048 encryption-subkey test keys),
  `unseal_keys_b64` carries the same ciphertext base64-encoded, and
  `-root-token-pgp-key` wraps the root token the same way (base64, like the b64
  field). Plaintext never leaves the server process. The init response carries
  **no** fingerprint echo — JSON and human output alike (re-probed 2026-12):
  artifact-to-operator binding is roster order plus the enrolment decryption
  check, pinned by `bao-init-pgp` as a 3×3 matrix (artifact _j_ opens with
  operator _j_'s key only), and the master fails closed on count anomalies or
  plaintext-shaped fields. The response is validated (counts, base64) before any
  artifact is written; an unreadable response is preserved verbatim in a 0600
  `INIT-RESPONSE.raw` and the node must be re-initialised, because the response
  is the only copy of the wrapped shares. A transport error or timeout after the
  request was sent (init has a 120 s timeout) is reported as "node may have
  initialised"; a 4xx refusal removes the pre-created output files. Operator
  names may not collide with `root-token`, `MANIFEST` or `INIT-RESPONSE`. A
  decrypted share is 66 hex chars and `sys/unseal` accepts exactly that raw
  content. (The `recovery_keys_*` fields belong to OpenBao's separate recovery
  feature — unused here, empty under a Shamir seal.)
- **Rotation.** `rotate-keys` replaces the removed `rekey` endpoint (2.7.3:
  `PUT /sys/rekey/init` → 405; design 8.3) and requires an authenticated client.
  It is nonce-based: `-init` returns
  `{nonce, pgp_fingerprints, verification_required, …}` (`pgp_fingerprints`
  echoes the rotation's wrapping keys and is null when none are supplied;
  `verification_required` defaults false — re-probed 2.7.3); every current
  holder then submits their own share via `rotate-keys -nonce …`, optionally
  directly from their own machine — the master distributes nonces, not shares.
  The completion response carries the new wrapped shares in the same format,
  plus a `verification_required`/`verification_nonce` pair and a `-verify` flag
  whose trigger the probe did not exercise (open item below; if it encodes a
  two-person confirmation it is a native hook for design 11.5's custodial
  rules).
- **Core backup.** `rotate-keys … -backup` stores wrapped copies of the shares
  in core (`-backup-retrieve` answers; payload shape unprobed). It is
  barrier-gated operational convenience, **not** a substitute for the offline
  3-of-5 escrow (design 4.5).
- **Consumption at unseal.** The operator decrypts their own artifact with their
  card (`gpg --decrypt`; PIN on the OpenPGP applet) and pipes the share into
  `unseal submit`; `sys/unseal` accepts the hex or the base64 form of the share
  plaintext on 2.7.3.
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
certificate TTL (design 10). Tracked as open items in design 10.

Added by the 2.7.3 probe (design 12.7): the `rotate-keys` verification trigger
(`verification_required` / `-verify`) and the `-backup-retrieve` payload shape;
the OpenPGP decryption key's touch policy (supported on YubiKey 4/5 via
`ykman openpgp keys set-touch`, now required at provisioning, A18) — verify on
the standardised model; double-wrapping to a PIV/age recipient is then only a
fallback for models without it; non-exportability of on-card OpenPGP keys (A23,
promoted from an open item); and the operator-unseal runbook's binding-section
update to OpenPGP-primary — including correcting its "age-plugin-yubikey FIDO2"
description, as that plugin binds a PIV/P-256 key, not FIDO2.

The open parts of root custody are with [share custody](../tier0/custody.md).
