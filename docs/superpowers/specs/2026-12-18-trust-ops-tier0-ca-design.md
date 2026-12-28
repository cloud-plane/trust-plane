# trust-ops-tier0: `ca init` and `ca sign` over a software card

Status: `ca init`, `ca sign` and the hardware card backend (sub-project 3, `card write|read|attest`) implemented. Date: 2026-12-18. Extends design 4.1, 12.2, 12.7 and
12.10 (`docs/design/operator-tooling.md`). Builds on
`2026-12-18-trust-ops-tier0-manifest-design.md` (sub-project 1).

## Goal

Sub-project 2 of three: the first code that touches CA key material.

- `ca init <root|transport|admin>`: generate the CA key, split it, wrap each
  share to its holder and stage it on a card.
- `ca sign <ca>`: reconstruct only that CA from a quorum of cards, validate a
  CSR against policy and a ticket, sign, zeroize.
- Cards are a **trait** with a software simulator (build feature `simulate`)
  and a hardware backend over PC/SC (`HwCards`, "Hardware backend (as built)"
  below). The shipped build has only the hardware backend.
- The ban list of `trust-ops-tier0-offline` shrinks in the same change
  (`ring`, `aws-lc-rs`, `aws-lc-sys` removed), with a comment in the check.

## Crypto stack (offline closure stays network-free)

Choice rule: for the CA key path use the most scrutinised implementation, not
the most convenient one. The `trust-ops-tier0-offline` check bans network and
TLS crates (`rustls`, `hyper`, `tokio`, ...), which is what keeps the binary
files-only. It no longer bans `ring`, `aws-lc-rs` and `aws-lc-sys`: they open
no connections, and the check's job is the network boundary, not a preference
for pure Rust.

| Need | Implementation | Why |
| --- | --- | --- |
| CA key generation, ECDSA P-384 signing, CSR signature check | `aws-lc-rs` | AWS-LC is FIPS 140-3 validated, fuzzed and partly formally verified; the online tool already builds it (cmake is in the package) |
| Random | `aws-lc-rs` `rand` (the `SystemRandom`), `getrandom` for non-key bytes | same |
| X.509 and PKCS#10 DER encoding and parsing | `x509-cert`, `der` (data types only) | encoding is not where the secret lives, and the output is checked by `openssl verify` |
| Wrapping each share to its holder's OpenPGP key | the `gpg` binary, run as a subprocess | GnuPG is the most scrutinised OpenPGP implementation, the ceremony ISO carries it anyway, and it removes `pgp` and `rsa` from the closure |
| Decrypting on a card | `gpg` (simulator: a throw-away key; hardware, sub-project 3: `gpg` with `scdaemon` over PC/SC) | one decrypt path for both |

No RustCrypto curve code (`p384`, `ecdsa`) is used. The tool assembles the
`TBSCertificate` with `x509-cert` types, signs the DER bytes with `aws-lc-rs`
and wraps them into the certificate itself, so the signing and the key
arithmetic stay inside AWS-LC. The interface the rest of the tool sees is the
48-byte big-endian P-384 scalar (the Shamir secret) and the SPKI public key;
the reconstructed scalar is loaded into AWS-LC and its public key is compared
with the recorded `public_key_sha256` before anything is signed. If the
Probed and confirmed with `aws-lc-rs` 1.20: `EcdsaKeyPair::generate`, the
scalar out through `private_key().as_be_bytes()` (48 bytes), and back in
through `from_private_key_der` with a minimal RFC 5915 `ECPrivateKey` (scalar
and curve, the public point derived). Scalars of the wrong length, zero, or at
or above the group order are rejected by AWS-LC.

### The `gpg` boundary

GnuPG is a subprocess handling a plaintext share, so the boundary is strict:

- run as `gpg --batch --no-tty --disable-dirmngr --no-auto-key-locate
  --no-auto-key-retrieve --no-emit-version --no-comments --no-default-recipient
  --no-encrypt-to --trust-model always --cipher-algo AES256 --compress-algo
  none`, with a cleared environment; the executable is the `gpg` on the caller's
  `PATH`, resolved before the environment is cleared (the Nix package pins
  it);
- a fresh `GNUPGHOME` (0700, a tempdir on the host's tmpfs, removed on every
  exit path, with `gpgconf --kill all` first so no agent outlives it);
- the holder's public key is imported from the roster, then its primary
  fingerprint must equal the pinned fingerprint and the key must carry an
  encryption-capable subkey of type Curve25519 or P-384 (`--with-colons`
  listing); an RSA subkey, an expired or revoked key and extra recipients are
  refused;
- the plaintext goes in over stdin and the ciphertext comes back over stdout;
  nothing secret is on a command line or in a file.

The start gate already guarantees no interface is up, so `gpg` could not
connect even if it tried; `--disable-dirmngr` and `--no-auto-key-*` make that
explicit.

No mlock in this sub-project: `unsafe_code` is forbidden workspace-wide, and
page locking belongs to the host-hardening module. The start gate already
refuses a host with swap or core dumps, which is what mlock defends against.
Secrets are `Secret`/`Zeroizing` buffers. The one residual: a share is in the
memory of the `gpg` process while it encrypts, which the same gate covers.

## Design

### Shares and artifacts

- A CA secret is the 48-byte P-384 scalar. `ca init` splits it with the
  existing `shamir::split` into `n` shares with the roster's threshold.
- The wrapped plaintext is `header || share`, where the header is
  `{version, set_id, ca label, x, threshold}`. `set_id` is 16 random bytes per
  generation, so a quorum drawn from two different generations (a stale card)
  is detected before combining, which Shamir alone cannot do.
- Each share is encrypted by `gpg` (public-key encrypted, integrity protected)
  to its holder's encryption subkey only. The ciphertext is written to the holder's card and, with `0600`, to
  `--out/<ca>/<holder>.share.pgp` for the ceremony record (custody material:
  never committed).
- `--out/<ca>/ca-record.json` is **public**: `{ca, env, set_id, curve,
  public_key_sha256, threshold, holders[{name, fingerprint, piv_object,
  artifact_sha256}] (the hash of the object on the card, tag line included), certificate_sha256}`. `ca sign` takes it as its trust
  anchor for the artifact hashes. It is checked against the pinned Tier 0
  document, so a record naming other holders is refused.
- The optional passphrase layer is **not** implemented here. `ca init` refuses
  a CA whose roster entry sets `passphrase_layer: true`, which fails closed
  (follow-up, design 4.1).

### The card trait

```rust
pub trait Card {
    fn serial(&self) -> &str;
    fn write_object(&mut self, piv_object: &str, bytes: &[u8]) -> Result<(), CardError>;
    fn read_object(&self, piv_object: &str) -> Result<Vec<u8>, CardError>;
    /// Decrypt a PGP message with the card's on-card key (PIN gated).
    fn decrypt(&self, ciphertext: &[u8], pin: &Pin) -> Result<Secret, CardError>;
}
```

The simulator (`--features simulate`) is a directory per card,
`<card-dir>/<serial>/{objects/<piv_object>, openpgp.key, pin}`, with the secret
key as armored file and the PIN in a file. It stands in for the card so the
protocol, the policy and the failure paths are testable; it gives none of the
card's non-exportability, and the binary built with it stamps `SIMULATED` in the
audit header and refuses prod (like `--degraded`).

### `ca init` (as built)

CA labels are `root`, `<env>-transport` and `<env>-admin`; outputs go to
`--out/<label>/` (0700, must not exist): `<holder>.share.pgp` (0600),
`ca-record.json`, and `root.crt.pem` or `ca.csr.pem`. The simulated build adds
`--cards <dir>`. The record is written
last, so a run that fails midway leaves no record for `ca sign` to trust; the
output directory then stays and must be removed deliberately before a retry.
The simulated-prod refusal applies to the `ca` commands only. Behaviour:

1. Open the session: the existing start gate, pin, exports and validation of
   `roster validate` (factored into one `session` module both commands use),
   plus `--env` selecting the CAs.
2. Refuse unless the CA exists in the roster for that env, has no existing
   record in `--out`, and every holder's key is a supported type.
3. Generate the key, split, wrap, write cards, write the record.
4. Root: also self-sign the 10-year certificate
   (`CN=<root_of_trust> Root CA`, CA:TRUE pathlen 1, keyCertSign+cRLSign,
   random 20-byte serial). Transport and admin: emit a PKCS#10 CSR for the root
   to sign (`ca sign root`).
5. Audit: `ca_init` for the CA, `card_write` per holder (object hash), and
   `file_transfer` for each output; the log never carries a share.

### `ca sign` (as built)

Differences from the draft below, all decided while building it:

- `--ca-cert` takes the signing CA's own certificate: the root's self-signed
  one, or the root-signed one of a transport or admin CA. The issuer name and
  authority key identifier come from it, not from a naming convention. It must
  carry the recorded public key, be a CA allowed to sign certificates, be valid
  now, and (when the record names one) be the certificate the record hashes.
- `csr_sha256` is the sha256 of the request **file as given to `--csr`**, the
  same hash the audit log records for it.
- The request may be signed with ECDSA and SHA-256, SHA-384 or SHA-512 (`openssl
  req` defaults to SHA-256); the algorithm identifier must match the signature.
  The certificate is always signed with SHA-384.
- The simulator's PIN comes from its directory; the card trait has no PIN
  argument, because the hardware backend asks for it itself.
- A node ticket carries 1 to 16 names (DNS names in lower case, or IP
  addresses); `sub-ca` and `operator` tickets carry none. TTL is 1 to 365 days
  for every profile (the placeholder ceiling).
- The checks run in this order: roster validity, record against the pinned
  roster, ticket against the request and the signer, the request's proof of
  possession and subject, the CA certificate, the output not existing, then the
  cards (every present card's artifact against the record, then the quorum),
  then decryption, the generation, the combination and the key check.
- A ticket signs once: the output `<out>/<ticket id>.crt.pem` is created with
  `create_new`.

Draft:

Inputs: `--ca`, `--env`, `--record`, `--csr`, `--ticket`, `--cards <dir>` (the
simulator), `--out`. The ticket is JSON
`{id, ca, env, csr_sha256, profile, subject_cn, san[], ttl_days}`.

1. Open the session (same gate). Verify the record against the pinned
   document, the CSR hash against the ticket, and every card's artifact hash
   against the record. All before reconstruction.
2. Read the objects, decrypt the shares on the cards (PIN), check the shared
   `set_id`, `ca` and threshold, combine, and verify the reconstructed key
   against `public_key_sha256` in the record. A wrong set or too few shares is an
   error, never a wrong key.
3. Validate the CSR and **build the certificate from the ticket**, ignoring
   every extension the CSR requests. Profiles:

   | Profile | Signer | Certificate |
   | --- | --- | --- |
   | `sub-ca` | root | CA:TRUE pathlen 0, keyCertSign+cRLSign, ttl at most 365 days |
   | `node` | transport | CA:FALSE, serverAuth+clientAuth, SAN equal to the ticket's, ttl at most 365 days |
   | `operator` | admin | CA:FALSE, clientAuth, digitalSignature, ttl at most 365 days |

   The CSR signature must verify (proof of possession), the key must be P-384,
   and the subject and SANs must equal the ticket's. A profile used with the
   wrong signer is refused.
4. Sign in process, write the certificate, append `ca_sign` and the file hashes
   to the audit log, zeroize. The certificate is a public output.

### Failure behaviour

Every check above fails closed before any key is reconstructed or any file is
written. Outputs are created with `create_new`, so a re-run never overwrites a
ceremony's artifacts.

## Testing

- **Unit:** share header encoding and set mismatch; profile rules (a CSR asking
  for CA:TRUE as a node certificate is signed as a leaf, with the requested
  extension ignored); ticket and CSR mismatches; algorithm refusal.
- **Rust functional tests** (`crates/tier0/tests`, `--features simulate`): the
  round trip `init root` -> `init transport` -> `sign root` (transport
  certificate) -> `sign transport` (node certificate), with the chain verified
  in process; a quorum with a stale card (older `set_id`), a tampered artifact,
  a wrong PIN and a CSR/ticket mismatch each refused with nothing written;
  `ca init` refusing `passphrase_layer`, an RSA holder and an existing record.
- **Nix check `trust-ops-tier0-ca`** (interop, host-side): holders' keys come
  from `gpg`; the check shows that (a) `gpg --list-packets` on a wrapped
  artifact lists exactly one recipient, the holder's encryption subkey, and
  `gpg` decrypts it to the share header, and (b) `openssl verify` accepts the
  chain the tool produced and `openssl x509 -text` shows the profile's
  extensions and nothing the CSR asked for beyond them. (b) is the
  independent-implementation check for the X.509 output; the wrapping is GnuPG
  on both sides, so (a) checks the recipient set and the header, not GnuPG.
- The package builds run `cargo test --features simulate` (a `checkFeatures`
  setting), while the shipped binary is built without it. The test phase needs
  `gnupg` on `PATH`; the shipped binary gets it from a wrapper.

## Hardware backend (as built)

- **`trust-ops-card`** (library): a `Transport` trait over PC/SC (the `pcsc`
  crate, a binding to libpcsclite that talks to the local `pcscd` socket), and
  the PIV applet over it: select, YubiKey serial (INS `F8`), AES management-key
  authentication, data objects `5Fxxxx` with command and response chaining. A
  3DES management key (cards before YubiKey 5.4.2) is refused. The card is held
  **exclusively** for one operation and released, so `scdaemon` can use the
  reader and another program cannot select a different applet between two of
  our commands; a reader held by another program is reported as busy, not as
  "no such card". An in-memory `FakePiv` (feature `fake`) implements the same
  APDUs for tests.
- **`HwCards`** (`card/hw.rs`): `CardSet` over those readers, found by serial
  among all readers. `write_object` authenticates with the management key
  (asked once per card per run), `read_object` needs no secret, and `decrypt`
  is `Gpg::decrypt_on_card`.
- **Decrypting on the card.** `gpg` runs in a fresh `GNUPGHOME` whose
  `scdaemon.conf` has `disable-ccid` (so `scdaemon` uses `pcscd`, not its own
  USB driver) and `reader-port <the reader>`. The holder's public key comes
  from the custodian pool in the manifest, so no extra input is needed. Before
  the PIN is sent: the key must match the pinned fingerprint, `gpg --card-status`
  must report the expected serial, and the card's decryption slot must hold
  exactly the holder's encryption subkey. The OpenPGP user PIN (not the PIV
  PIN) goes in on stdin with a loopback pinentry; the ciphertext is a file.
- **Secrets from the operator.** Two prompts on the controlling terminal with
  echo off (`rpassword`): the management key (hex) to write, the OpenPGP PIN to
  decrypt. Neither is an argument, a file or an environment variable.
- **Card policy** (manifest `card_policy`, design 12.5). `Card::state()` reads
  the decryption key's touch mode and the user PIN's remaining tries **from the
  OpenPGP applet itself** (`trust_ops_card::OpenPgp`, `GET DATA` `D7` and `C4`,
  no PIN), not from `gpg --card-status`: gpg's `uif` line is a yes/no flag that
  shows `fixed` and `cached` as `on`, which would pass a `cached` card against
  a `touch: on` policy. `ca init` and `ca sign` open every card, read its state
  and refuse a weaker one (`on` is met by `on` or `fixed`; `fixed` only by
  `fixed`; `cached` and `cached-fixed` count as `off`; the PIN counter must be
  at least `min_pin_retries` and not 0) **before** a key is generated, a share
  written or a PIN sent. `ca sign` checks every card it finds, not only those
  it decrypts with, so a weak card cannot sit in a quorum. The audit entries
  of `card_write` and `card_read` carry `card_touch` and `card_pin_retries`.
  The simulator reads `touch` and `pinretry` files in the card directory
  (defaults `off` and 3).
- **Writes never replace a share silently.** `ca init` and `card write` read
  the target object first; one that holds anything stops the command (before a
  key exists, for `ca init`) unless `--replace` is given, and the replaced
  hash is audited as `replaced_sha256`. A re-run of `ca init` on the cards of a
  live CA would otherwise make that CA unrecoverable. An empty or never-written
  object is free (`CardError::NoObject`).
- **PIV object ids** are `5fxxxx` except `5fc1xx` (NIST PIV objects, the
  certificates among them) and `5fffxx` (Yubico's), which the card uses
  itself; the roster validator (`E_PIV_OBJECT`) and the card layer both refuse
  them.
- **The CA certificate** given to `ca sign` must be a CA that can sign, carry
  the subject `ca init` gave it (`<root_of_trust> Root CA`, or `<root_of_trust>
  <label> CA`) and, for the root, verify under its own key. A transport or
  admin CA's certificate is not yet checked against the root's signature:
  `ca sign` is not given the root certificate (ROADMAP).
- **Refusals are audited.** After the session opens, every refusal (an invalid
  roster, a card that is not a custodian's, a card that cannot be opened, an
  unwritable `--out`) appends a `failed` entry with the reason. `--out` is
  created and checked before any card is read, so a bad output place costs no
  PIN tries; the certificate is removed again if its audit entries cannot be
  written.
- **Where a share lives on the card.** A holder serves several CAs, so a card
  holds a varying number of share objects. The PIV object is derived from the
  CA alone (`CaKind::piv_object`): root `5fc10d`; transport `5fc10e` dev,
  `5fc10f` stage, `5fc110` prod; admin `5fc111`, `5fc112`, `5fc113`. It is the
  same on every holder's card, a holder with fewer CAs leaves objects empty, and
  two CAs cannot meet in one object. A holder entry may carry `piv_object` to
  override it (a card that already uses the derived id for something else); the
  validator checks the effective ids against the reserved ranges and against
  every other CA the same holder serves (`E_PIV_OBJECT`), and the record names
  the id used.
- **The object tag.** A card's objects cannot be listed, and another program
  may have used the id. So the object is one text line, then the wrapped share:
  `trust-ops share v1 ca=<label> set=<hex>\n<OpenPGP message>`. The line is not
  secret (both values are in the public record) and not trusted: `ca sign`
  still checks the object's hash against the record and the decrypted header
  against the record, and refuses an object whose tag names another CA or
  generation. The tag is what lets a write say what it would replace. The
  `<holder>.share.pgp` file next to the record holds the wrapped share alone
  (so `gpg` reads it as it is); `artifact_sha256` is the hash of the object on
  the card.
- **Replacing what a card holds.** `--replace` replaces a trust-ops share and
  the refusal names it (CA and generation); data that carries no tag needs
  `--replace-foreign`, and `--replace` does not cover it. Both apply to `ca
  init` and `card write`, and the audit records the replaced hash.
- **Cards one at a time.** The holders' cards are rarely all plugged in at
  once. The card set hands out a card with `fetch` (any one of several wanted
  serials) and takes it back with `release`. The hardware backend, when it
  cannot find a card, tells the operator whose card to insert (any one of the
  remaining holders', for `ca init` and `ca sign`) and polls until it appears, for
  15 minutes (then a timeout error; the wait is fixed, not an option; the
  simulator never waits). A card it asked for is asked to be removed again on
  `release`, so a one-reader machine never holds two. A card already in a
  reader is used without a prompt and left alone. `ca init` looks at every card
  (policy, occupied object) in a first round and hands each back before a key
  exists, so a weak card or a holder who never comes stops the ceremony with
  nothing written; it fetches each card again in a second round to write it,
  and refuses if the card changed in between.
  In both rounds the holders come in any order; the record keeps roster order. `ca sign` reads, checks and
  decrypts each card as it is fetched and stops at the threshold, in roster
  order among the cards present: a card it never asks for is never read, so
  the card policy binds the cards used, not every holder's. The simulator
  never waits.
- **The root counts as prod.** `--env` selects a run's CAs, but the root
  signs every env's transport CA. A run on the root, and a `card` command on
  an object that holds a root holder's share, is gated as prod whatever
  `--env` says: `--degraded` is refused, the simulator and one-card builds are
  refused, and the pin, the Tier 1 exports and the audit are required. The one
  exception is a test hook (`TRUST_OPS_SIMULATED_ROOT_OK`) that exists only in
  a `simulate` build, which is never shipped; the one-card build never honours
  it. Real-hardware testing of the root therefore needs a ceremony host.
- **One-card test build** (`--features one-card-test`): the threshold floor
  (roster validator, Shamir) drops to 1 so one real card can run a whole
  ceremony. `Session::open` refuses prod for every command in such a build,
  and the audit header records `one_card_test`.
- **`card write|read|attest`**: each needs a session (`--audit-dir`,
  `--actor`; the manifest pinned) and a `--serial` that is a custodian's
  `card_serial`, and `--object` as `5fxxxx` on every backend. `write` reads the
  object back and compares; `read` exports to a new file; `attest` prints the
  sha256 and, with `--expect-sha256` (a holder's `artifact_sha256`), fails when
  it differs. Audited as `card_write` and `card_read` by hash and size, never
  by content.
- **Simulator selection.** In a `simulate` build `--cards <dir>` selects the
  simulator; without it the build uses the real readers.

Verified on a real YubiKey 5 (firmware 5.8.0), recorded in design assumptions
A17 to A20 and A23: custom object ids accept authenticated writes and refuse
unauthenticated ones, reads need no secret, an object holds 3052 bytes and a
smaller rewrite leaves no tail (A17, A20); objects and the on-card key survive
a power cycle (A19); a decrypt waits for a touch when the key's policy is `on`
(A18); an on-card generated key reports `GENERATED`, attests under the card's
OpenPGP attestation certificate and cannot be exported (A23). These are
`#[ignore]`d tests that need the environment variables named in them (and,
for A18, a person at the key); they are not in the Nix checks. Open: `fixed`
touch policy, and the attestation chain up to Yubico's root.

## Out of scope

The passphrase layer, name constraints on sub-CA certificates, mlock,
`node-cert csr`, a pending-CSR queue, CRLs, re-share and rotation, and a PIV
`ClientIdentity` signer.

## Open items

- The profile TTL ceilings are placeholders (365 days) pending open item 10 of
  design 10 (operator certificate TTL).
- Whether `ca-record.json` should be committed downstream (it is public) or
  carried with the ceremony media.
