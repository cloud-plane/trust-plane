---
title: "Root of Trust: Tier 0 Root CA Ceremony"
linkTitle: "Tier 0 ceremony"
weight: 9
---

Part of the [Tier 0 design](index.md). Section numbers are global across the
parts of the Root of Trust design.

Step-by-step procedure for the Tier 0 root CA — the offline root that anchors
the whole PKI hierarchy (design 4.1). The custody decision and its rationale
live in design 4.1 and design 10; the standing rules every ceremony obeys
(approved ticket, witness, recorded video, signed transcript, reproducibly built
live ISO) live in design 4.1.4. This page is the operational companion: what to
run, in what order, and which parameters a deployer may select.

The ceremony commands are implemented in `trust-ops-tier0` (design 4.1.4); the
command reference and a step-by-step walkthrough are in [Tier 0 CLI](cli.md).
The scripts design 4.1.4 requires in the repository call that tool, on the
pinned toolchain (`gpg` from the nixpkgs pin).

## Custody options (deployer-selectable)

Design 4.1 selects **Option A′** as the default (decision recorded in design
10). A deployer with different hardware or regulatory constraints may select
another option; the procedure changes only at "stage shares" and "sign".

| Option           | Share storage                                                                                                                                                                             | Recovery above threshold                                                     | Recovery below threshold                             |
| ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- | ---------------------------------------------------- |
| **A′ (default)** | Shamir shares, PGP-wrapped to each holder's roster OpenPGP key, written **only** to PIV data objects (retired certificate objects, `5fc10d` onwards) on the custodians' dual-applet cards | Reconstruct in RAM on the air-gapped signing machine; software-sign from RAM | New root ceremony + dual-trust rollover (design 8.2) |
| A                | The same split on offline media (paper, encrypted files)                                                                                                                                  | Same, from media                                                             | Same                                                 |
| A″               | Nothing written: a non-exportable touch-always key generated inside one token                                                                                                             | — (no shares exist)                                                          | Full rollover only                                   |
| B                | Key generated inside a quorum HSM (YubiHSM 2 or similar), kept offline                                                                                                                    | Hardware-enforced quorum at execution time                                   | Rollover                                             |

Design 4.1 records why A and A″ were rejected as the default (written-down key
material; no recovery below a full rollover) and B as the heavier option.
Parameters a deployer may vary **within** A′ without leaving the design:

- the split threshold M-of-N, per CA (proposed: eight custodians, root 5-of-8,
  transport CA 3-of-8 — open item 9 in design 10, recorded per CA in the
  roster);
- the signing path: RAM-software signing is the default; importing the
  recombined key into a dedicated touch-always signing token is the open variant
  (assumption A21, design 12.8) — importing lets the key rest in a token between
  ceremonies, so it needs its own verification;
- the card fleet: models, spares and the refresh cadence (assumptions A19/A22);
- an optional **ceremony passphrase layer** (hardening, off by default; see
  below).

## Optional hardening: ceremony passphrase layer

A deployer may require a second factor that no custodian holds. The key is
AEAD-encrypted under a key derived (Argon2id) from a ceremony passphrase, and
the **ciphertext** is what gets Shamir-split to the cards. A signing session
then needs the M cards **and** the passphrase, so a custodian quorum alone
cannot sign: it addresses collusion among M holders and theft of cards plus
PINs, most relevant for a low-threshold CA. It is a per-key roster setting
(`passphrase_layer`), off by default.

- The passphrase is held by a role separate from the custodians (a pair of
  ceremony officers), at least eight diceware words, one per key. It is entered
  through the ceremony master's no-echo, zeroizing prompt; it is never on argv,
  in a file or in the transcript. The transcript records the KDF parameters
  only.
- Reconstruction yields ciphertext only. The AEAD tag is the sole verifier: no
  stored hash allows guessing the passphrase without the shares.
- Custody: a sealed tamper-evident copy in each of two safes, or memorised
  halves held by two officers, checked at every yearly session. Losing the
  passphrase equals losing below threshold (rollover, design 8.2), so the copies
  matter.
- This is a documented exception to "nothing is ever written down" (design 4.1)
  when the passphrase is kept on paper; it is useless without M cards.
- A re-share splits the ciphertext again and leaves the passphrase unchanged;
  rotating the passphrase needs a full reconstruction and a new split.

## Other offline CAs: transport and (optionally) admin

The Bao transport CA follows the same generate-and-stage and signing procedures
with its own roster record: its own keypair, split, threshold and PIV object ID
per card, so a signing session reconstructs only the CA needed. It is signed by
the root in the annual ceremony (renewal re-signs the same key). The baseline
has no admin CA: operator certificates are self-signed on the cards and pinned
in the roster (design 12.9). Under the admin-CA hardening the admin CA follows
this same procedure with its own record. Mid-year sessions — a replaced node's
transport certificate, and with an admin CA a new operator — collect CSRs and
batch them into one session. The signer validates each CSR against the roster
and policy and applies name constraints, EKUs, TTL and the CA flag itself, and
the person being enrolled never counts toward their own certificate's quorum
(design 4.1.1). The ceremony passphrase layer below is recommended for these
low-threshold CAs.

## Roles and standing rules

One ceremony officer (the security officer or delegate), M-of-N custodians (the
card holders), a witness who is not the officer, and a recorder. Every ceremony
has an approved ticket, recorded video and a signed transcript in the audit
shape of design 12.3: every command and output **except secret values** —
fingerprints, object IDs and sha256 hashes only, never a share, never key
material, never an artifact blob. Two people present for every write to custody.

One ceremony at a time, from a clone that is up to date. After each command the
witness records the `audit head` that `verify` prints, and brings it to the next
`ca sign`, which requires it. A forked audit chain is
[discarded on one side](cli.md#discarding-a-forked-ceremony).

## Before the first ceremony

- **Appendix A gate.** Assumptions A17–A20 verified on the actual card models
  (PIN-policy enforcement on PIV data objects, touch applicability, firmware
  persistence, `ykman piv objects` surface) — with the wrapping carrying secrecy
  an A17 negative result costs friction, not secrecy, but object persistence
  (A19) and card longevity/spares (A22) are load-bearing and are verified here
  too.
- **Cards provisioned**: unique non-default PIN per holder (factory defaults are
  unacceptable — design 4.1.4), management keys per the ceremony script, PIV
  applet version recorded.
- **Roster validated** (design 4.1.3): per CA, the M-of-N Tier 0 custodians with
  unique fingerprints and armored OpenPGP **encryption-subkey** public keys
  (Tier 0 keys, distinct from every Tier 1 key); a `pivObject` ID per CA per
  card; `roster validate` rejects duplicates, malformed or non-hex entries,
  thresholds below 3, a root threshold below a sub-CA's, and any person,
  fingerprint or card serial that is also in the Tier 1 set.
- **Air-gapped host** with the reproducibly built ceremony live ISO, hash
  verified by two people (design 4.1.4); recording set up; transcript tooling
  checked.

## Ceremony: generate the root and stage shares

1. Open the ceremony: two-person ISO hash verification on video, roles
   announced, transcript started.
2. Validate the roster; confirm every custodian's card is present; each PIN is
   entered by its holder only, never recorded, never shared.
3. Generate the keypair **in ceremony RAM** on the air-gapped host — never
   inside a token: a PIV key is non-exportable and could not be split (design
   4.1). ECC P-384, 10-year validity. Self-sign the root certificate; record the
   certificate and its fingerprint in the transcript (the public certificate is
   not secret material; the private key never leaves RAM).
4. Split Shamir M-of-N per the roster threshold (with the passphrase layer
   enabled: AEAD-encrypt the key first and split the ciphertext). Before
   anything leaves the host, verify the split by reconstructing from an M-subset
   (the design 4.5 step-3 pattern, applied to the root).
5. Wrap: PGP-encrypt each share to its holder's roster Tier 0 key (the
   encryption subkey). Plaintext shares exist only in RAM, per recipient, and
   are wiped after wrapping (design 12.4 rules apply to the ceremony master:
   zeroizing buffers, stdin only; pages are not `mlock`ed, since the tool
   forbids `unsafe` code and the host check refuses active swap and core dumps
   instead).
6. Stage to cards: `ca init` writes each ciphertext, behind a line naming the CA
   and the generation, to the holder's PIV data object (a retired certificate
   object by default; the roster may name another). The write needs the card's
   management key.
7. Read back: `ca init` reads each object back, compares it and records its hash
   in `ca/<label>/ca-record.json`. Copy the hashes to the transcript. Never a
   share value.
8. Zeroize: RAM buffers wiped, tool exits (design 12.4).
9. Custody hand-off: cards into tamper-evident bags, logged, to geographically
   separate sites (design 4.1.4). PINs stay with their holders, stored
   separately from the cards.

The cards are the **only** resting place of the root's key material: no paper,
no files, no disk copies, no escrow archive (design 4.1).

## Ceremony: signing

Annual intermediate signing, transport CA renewal (and admin CA renewal under
that hardening), and rollover signing all follow the same shape (the hierarchy
and the name constraints of what gets signed: design 4.1):

1. The ticket names the exact artifact hash; it is in the transcript **before**
   any reconstruction. The ticket's own sha256 goes to the custodians apart from
   the ceremony directory, and `ca sign --ticket-sha256` takes it. Before each
   PIN the tool prints what will be signed; a custodian who did not approve that
   enters nothing.
2. Quorum verified against the roster (`roster validate`); the M custodians are
   present with their cards.
3. Per holder: export the wrapped object from the card; decrypt **on-card with
   the holder's PIN** into a zeroizing buffer. The share plaintext never touches
   disk, argv or shell history.
4. Recombine in RAM (with the passphrase layer: enter the passphrase, then
   decrypt the recombined ciphertext); verify the recovered key's fingerprint
   and certificate against the roster and the transcript records.
5. Sign (RAM-software by default; the touch-gated import variant is the open
   option above).
6. Zeroize every buffer. Re-attest the card objects — unchanged. The witness
   countersigns the transcript; artifact hash and signatures are recorded
   (design 12.3 shape).

## Ceremony: re-share (card refresh, not a rekey)

Triggers: a dead or lost card **above** threshold; a card near end of firmware
support (A22); object-level surprises the A17–A20 verification anticipated; a
custodian joining, or **leaving or demoted** (within 30 days, design 4.1.4).

`trust-ops-tier0` has no re-share command yet. Until it has one, the only way to
give a replacement card a share is `ca init`, which makes a **new CA key** (for
the root, a rollover). The ceremony is meant to run like this:

A replacement card carries a new key, and a share is encrypted to one holder's
key, so the lost share cannot be moved or recovered from the other holders'
shares alone. The key is combined and split again:

1. Update the roster (the holder's fingerprint, public key and card serial) and
   pin it anew. It must be validated and witnessed as the first one was.
2. A quorum of holders whose roster entry is unchanged decrypt their shares
   on-card (PIN). Combine them in RAM and check the key against the CA
   certificate.
3. Split with fresh randomness over the updated roster, wrap and stage as above,
   on **every** holder's card. The new record replaces the old one.
4. Once per CA the replaced holder had a share of.

PIV objects have **no delete**: writing the new share over the old one is the
only removal. A lost or dead card keeps its old share, and M shares of the old
split still give the same key. If a card may have been stolen rather than lost,
treat it as a compromise suspicion (rollover, below), not as a re-share.

## Ceremony: rollover

Triggers (design 8.1/8.2): loss **below** threshold, compromise suspicion, or
deliberate expiry-driven refresh. Rollover is the **only** recovery below
threshold — there is no escrow of last resort:

1. Run the full generate-and-stages ceremony for the new root (above).
2. Dual-trust window (design 8.2): old and new roots in every trust store;
   intermediates re-issued under the new root (CSR flow per design 4.1); leaves
   re-verified against the new chain.
3. Retire the old root at the window's end; the transcript records the
   retirement and the trust-store updates.

## What never happens

- No share, wrapped artifact, or key material on paper, in files, on disk
  images, in git, or on nodes (design 4.1, 12.3) — the cards are the only
  resting place, and even their ciphertext leaves only via on-card decryption
  into RAM.
- No reconstruction outside the air-gapped signing machine; no plaintext share
  in argv, history, or logs; no signing without quorum verification and a
  transcript.
- No object left unattested; no card with a factory-default PIN; no root key
  generated inside a token (it could not be split).

## Rehearsal and tests

There is no hardware Tier 0 rehearsal yet — it needs the verified card fleet
(the A17–A22 pass) and is tracked as future work. The software analogue is
proven: the wrapped-init bootstrap protocol uses the same artifact, wrapping,
binding and enrolment-decryption pattern with **test PGP keys standing in for
roster operator keys**, and is pinned end to end by the `bao-init-pgp` fast
check — see [OpenBao bootstrap](../../development/openbao-bootstrap.md) and
[Testing](../../development/testing.md).

## See also

- Design 4.1 (custody options and the hierarchy), 7.6 (ceremony rules), 8.1/8.2
  (loss and rollover), 10 (the recorded decision), 12.2/12.3/12.5 (tooling,
  audit shape, roster), Appendix A (A17–A22).
- [OpenBao bootstrap](../../development/openbao-bootstrap.md) — the day-0
  ceremony beneath this root;
  [Operator unseal](../../development/operator-unseal.md) — the same discipline
  at the seal barrier.
