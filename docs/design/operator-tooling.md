---
title: "Root of Trust: Operator Tooling"
linkTitle: "Operator tooling"
weight: 12
---

Part of the [Root of Trust](../) design. Section numbers are global across the
parts of this design.

## 12. Operator tooling (ceremony and unseal driver)

The Rust helper the roadmap calls for: one tool that drives the day-0 ceremony
(design 4.5), the M-of-N operator unseal (design 11.5) and the key rotation
that turns a 1/1 seal into a Shamir quorum (design 8.3), and that records every
step in an auditable log. Shares are wrapped server-side by OpenBao's native
PGP support (design 12.7): the tool orchestrates and records the ceremony but
never holds plaintext share material. Its job is the part OpenBao cannot audit
itself: `sys/unseal` is unauthenticated while sealed and the audit devices only start after unseal, so
the helper's log is the attribution record for the whole sealed window (the
operator-unseal runbook; design 7.7). It is the operator-facing counterpart to
the automatic TPM path and the successor to the shell `trust-tpm-tools` unseal
helper the roadmap wants replaced.

### 12.1 Shareable core, thin frontends

The implementation is split so a GUI can be added later without touching the
logic that matters:

- `trust-ops-core` (lib) holds **all** domain logic: the OpenBao client (HTTP
  and the local unix socket), the ceremony state machine (init / join / rekey),
  the unseal submission, roster loading, the audit writer and secret handling.
  It is **frontend-agnostic** — no argv parsing, no `stdout`/`stderr`/TTY
  assumptions, and it does not depend on a CLI framework.
- `trust-ops-cli` (bin) is a thin **clap** adapter: parse arguments, call the
  core, render the result. It is the only place that owns human- or
  JSON-shaped output.
- `trust-ops-gui` (future) is another frontend over the same core.

What makes the core GUI-shareable is its interface, not just its packaging: the
core exposes a **typed async API** plus a **structured event stream** (a sink or
channel of progress/result events). Both frontends subscribe to the same events
and neither re-implements logic; core operations are cancellable and emit
progress, so a GUI can render an init or an M-of-N collection live while the CLI
prints the same events as text. The core never assumes a terminal. This is the
split the runbook already anticipates when it asks the helper to "parse the
unseal progress response, retry, and poll seal-status" — that behaviour lives in
the core and is rendered by whichever frontend is attached.

### 12.2 Subcommand surface

The clap groups (exact flags settled at implementation; the surface is pinned
here):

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
- `unseal submit` — the submit side: share into an mlocked buffer, the three
  transports (VPN-direct, bastion-exec, TLS-over-stdio), progress and polling.
- `audit tail` / `audit verify` — stream and re-derive the hash-chained log.
- `roster show` / `roster validate` — inspect and validate the roster (public
  keys, fingerprints, threshold) and the key-free artifact manifest.
- `card write` / `card read` / `card attest` — PIV data object staging, the
  **primary** path for the Tier 0 root shares (design 4.1 Option A′, design
  10): `write` PGP-wraps each Shamir share to the holder's roster OpenPGP
  key (the key that wraps their unseal artifact, design 12.7), imports the
  ciphertext into the Yubico-writable range and attests the object hash;
  `read` exports the object and decrypts it on-card with the holder's PIN
  into an mlocked buffer, attesting the plaintext share hash; shells out to
  `ykman piv objects` and the OpenPGP card. Also serves the card-held
  unseal artifacts as a contingency. Verified before the first root
  ceremony: A17–A20 — the wrapping carries secrecy, the firmware object
  gating (A17/A18) hardens instead of guarding; the on-card OpenPGP key's
  non-exportability and touch policy (A23, A18) carry the weight.

### 12.3 Audit schema (a security property)

The log is append-only JSON lines, hash-chained: each line carries
`{ts, actor, action, target, outcome, progress?, detail?, prev_hash, line_hash}`
with `line_hash = sha256(prev_hash ‖ canonical(line))`, so `audit verify`
detects edits and truncation. `action` is a closed enum (`init`, `join`,
`rekey`, `unseal_submit`, `seal_status`, `roster_change`, `error`).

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
(design 4.1). The enforcement is structural: secret types live in the core, and
the audit/event payload types are built so they cannot include them, so no
frontend can log a secret by accident.

### 12.5 Placement and inventory binding

The node-agnostic protocol — the ceremony driver, the unseal submission and the
audit log — lives **upstream** under `pkgs/` as the Rust helper the roadmap
wants: the first Rust crate in this repository. The per-root roster and targets
are **downstream** site data, bound from the inventory manifest derivation
(`nix build .#<env>-<site>.inventory`); the tool fails closed when the roster is
missing. Protocol upstream, roster downstream.

The roster contract is public data only — the same class as the `adminAccess`
SSH keys already committed per site: M-of-N custodians per root set (design 11.5; "root set" here is the OpenBao seal's custodian set, not the Tier 0 root CA),
each operator `{name, role, fingerprint, armored OpenPGP encryption-subkey
public key}` — plus a `pivObject` id (required for the Tier 0 root-share roster, design
12.2; optional for unseal artifacts, which are card-held only as a contingency). The runbook's age/PIV binding stays available as a
secondary anchor, design 12.8. Fingerprints are **unique per root set** — that is what makes
artifact-to-operator assignment deterministic given the server's ordered
fingerprint echo — and `roster validate` rejects duplicates, malformed or
non-hex entries. The inventory derivation inlines the armored pubs into the
JSON manifest the tool consumes: `{root, site, threshold,
operators[{name, role, fingerprint, public_key_armor}], nodes[{name, ip}],
targets{health}}`. Private material and wrapped artifacts never enter the
downstream repository (design 12.3).

### 12.6 Packaging and tests

Package with `buildRustPackage` and a pinned `cargoHash` (or vendored deps),
exposed as a flake package and in the dev shell (`cargo`, `rustc`, `clippy`,
`rustfmt`). Tests: `cargo test` in the core for the audit hash chain, the
ceremony state machine and roster parsing; a VM test that rewires the
downstream `dev-operator` simulator onto the tool's simulate mode to prove
init → join → unseal → audit end to end (new behaviour ships with a VM test);
and docs-lint for the citations above.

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
  closed on count anomalies or plaintext-shaped fields. A decrypted share is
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

Whether mTLS is required on the API listener (an assumptions item like A1/A2),
and whether FIDO2 attestation binds `actor` to the operator's YubiKey, are both
open; the async runtime (tokio) and the exact event-stream shape (callback trait
vs channel) are settled in the crate skeleton. Tracked as open items in
design 10.

Added by the 2.7.3 probe (design 12.7): the `rotate-keys` verification trigger
(`verification_required` / `-verify`) and the `-backup-retrieve` payload shape;
the OpenPGP decryption key's touch policy (supported on YubiKey 4/5 via
`ykman openpgp keys set-touch`, now required at provisioning, A18) — verify
on the standardised model; double-wrapping to a PIV/age recipient is then only a
fallback for models without it; non-exportability of on-card OpenPGP keys
(A23, promoted from an open item); and the operator-unseal runbook's binding-section update to
OpenPGP-primary — including correcting its "age-plugin-yubikey FIDO2"
description, as that plugin binds a PIV/P-256 key, not FIDO2.

Added with the root-custody decision (design 10): the M-of-N split
threshold for the root shares (proposed 3-of-5, mirroring the U escrow —
open item 9 in design 10) and the touch-gated signing-token import variant
(assumption A21), rejected by default in favour of RAM-only signing:
importing would let the root key rest in a token between ceremonies.

Root shares on the custodians' cards (design 4.1 Option A′) are the
**selected** Tier 0 custody: the ceremony tool generates the keypair in
mlocked RAM, splits it, PGP-wraps each share to the holder's roster key,
stages the ciphertext on their card and reconstructs only on the
air-gapped signing machine at each ceremony — the recombined key never
rests anywhere (design 12.4). Card-held unseal artifacts remain a
**contingency**. The share cards are verified before the first root
ceremony (A17–A20): the wrapping carries secrecy, so firmware object
gating hardens instead of guarding; persistence (A19) and longevity/spares
(A22) stay load-bearing. The same `card write|read|attest` commands and
roster contract serve root shares and unseal artifacts; only the payload
differs.