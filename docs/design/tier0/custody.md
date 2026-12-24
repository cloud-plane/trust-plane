---
title: "Root of Trust: Tier 0 Share Custody"
linkTitle: "Custody"
weight: 2
---

Part of the [Tier 0 design](index.md). Section numbers are global across the
parts of the Root of Trust design.

### 4.1.2 Share custody

- **Option A′ (selected, design
  10):** the keypair is generated in
  RAM on the air-gapped ceremony host (live ISO) — outside any
  token, because a PIV key is non-exportable and could not be split — then
  Shamir-split M-of-N (proposed: eight Tier 0 custodians, root 5-of-8;
  threshold and holders recorded per CA in the roster). Each share is
  PGP-wrapped to the holder's roster **Tier 0** OpenPGP key (never a key that
  also wraps a Tier 1 unseal artifact, design 12.5), and only the ciphertext is written,
  **only** as a PIV data object, by default one of the retired certificate
  objects (`5fc10d`–`5fc113`, one per CA), which YubiKeys and other PIV cards
  both store (`ykman piv objects import`, management key; reads need no PIN,
  A17), one share per custodian card and CA;
  the same dual-applet card holds the OpenPGP decryption key. A roster may
  name another object per holder, also in the Yubico-writable range
  (`5f0000`–`5fffff`) on a YubiKey. A card other than a YubiKey needs an AES
  management key. The OpenPGP applet's private use object
  `0102` was not selected as storage: seven Curve25519 shares take 2116 of its
  4096 bytes, seven RSA-4096 ones would take 5224. Objects are
  hash-attested at write and re-attested at every read, the plaintext
  share after decryption (`card write`, `card attest`, `card read` —
  [4.1.4](ceremonies.md)). Nothing is ever written down: no paper, no files, no disk
  copies — the cards are the only resting place and the escrow. Secrecy
  does not ride on unverified firmware object gating: an unprotected
  export yields ciphertext only, and decryption needs the holder's card
  and OpenPGP PIN, with touch required on the OpenPGP decryption key
  (A18; gating A17 hardens the object layer instead of guarding it).
  Provisioning generates that key **on the card** (never imported, so it
  is non-exportable, A23), sets the touch policy and unique non-default
  PINs per card — design 4.1.4. The ceremony host and live ISO are fully
  trusted with the whole key while it exists in RAM: the recombine-and-sign
  step runs in-process in the ceremony tool's memory (design 12.4; not yet page-locked,
  so the host check refuses swap and core dumps),
  never through a shell-out that would place the key in a file or another
  process. Signing (annual intermediate
  signing, transport CA renewal, rollover) is a ceremony on the
  air-gapped signing machine: verify the quorum approvals, export the M
  ciphertext objects, decrypt each on-card with the holder's PIN into
  zeroized buffers, recombine, sign, and wipe — software signing, because
  the recombined key lives in RAM and not in a token (ykman exposes no
  signing operation); RAM signing carries no touch approval — the
  touch-gated import variant stays an open option (design 12.8,
  assumption A21). Loss below threshold is answered by a new root ceremony
  plus dual-trust rollover ([8.1](../resilience.md), [8.2](../resilience.md));
  a dead card above threshold is a re-share (re-import) ceremony, not a
  rekey. A card also holds its custodian's key for the externally stored
  unseal artifact (design 12.7), so one dead card costs that holder both
  the root share and their U share, and the on-card key has no backup:
  the U share is recoverable only through a new `rotate-keys` (design 8.3),
  and roster design must keep the root and U quorums from failing together
  (do not assume independent failures; spares and re-share cadence, A22).
  Verified before the first root ceremony: A19/A22 (object persistence,
  token longevity and spares) and A23 (non-exportable on-card OpenPGP key)
  — load-bearing for the share cards; A17/A18 harden the object layer and
  do not gate the ceremony. Custody and the refresh
  cadence across the 10-year validity: design 4.1.4 and assumption A22.
- **Optional hardening — ceremony passphrase layer** (off by default, per
  key): the key is AEAD-encrypted under an Argon2id-derived passphrase and
  the ciphertext is what Option A′ splits, so signing needs the M cards **and**
  a passphrase held by a role separate from the custodians. It removes
  "M colluding custodians can sign" and is a documented exception to
  "nothing is ever written down" when the passphrase is kept on paper;
  procedure in the Tier 0 ceremony runbook ([4.1.3](people.md) roster flag).
- Alternatives considered, not selected — **A**: the same generation and
  split with the shares on offline media (paper, encrypted files) —
  rejected: a file or paper copy of a share is usable without the custodian's
  card and key, so it needs its own custody chain; A′ binds each wrapped share
  to a non-exportable key on the custodian's own card and writes nothing down. **A″**: a non-exportable touch-always P-384 PIV key generated
  inside a dedicated token, nothing written anywhere — rejected because
  non-exportability forbids any share: one dead or locked token takes the
  root with it, and the only recovery is a full rollover. **B**: generated inside an HSM with
  M-of-N authentication (e.g. YubiHSM 2 or quorum-card HSM), kept offline —
  the only option with execution-time quorum over a non-exportable key. PIV
  tokens with touch-always remain the offline root's share store (and the
  optional signing target).
- **Why not threshold signatures on the tokens:** the YubiKey PIV and OpenPGP
  applets implement standard single-key operations on non-exportable keys only
  — no partial-signature or MPC primitive — so no scheme lets M tokens jointly
  produce a key or a signature without each holding a share of it. Persistence
  of the root between ceremonies therefore requires shares in a store or a
  device holding the whole key (Option B); by decision (design 10) that
  store is token objects holding wrapped shares — never paper or files — so
  the custodians' YubiKeys are both the escrow and the custody. Encrypting
  the whole key to every token (multi-recipient) is possible but weaker
  than M-of-N: one token plus its PIN unlocks everything; the per-share
  wrapping of A′ is not that scheme — the split comes first and each
  recipient holds exactly one share.

**Custody.** Each offline CA uses Option A′ (above): its own split,
thresholds and PIV object per card. Proposed: eight Tier 0 custodians, root
5-of-8 (about one signing a year, ten-year impact), transport 3-of-8 (occasional
mid-year sessions for a replaced node) and, when present, admin 3-of-8 (a new
operator). The
Tier 0 custodians and the Tier 1 operators are disjoint sets ([4.1.3](people.md)):
a dead card is then recovered within its own tier (Tier 0 by a re-share, Tier 1
by `rotate-keys`), and a custodian quorum can forge neither an unseal share nor
SSH access. The optional ceremony passphrase layer (above) is recommended
for the 3-of-8 CAs, where the quorum is the thinnest.

CA shares on the custodians' cards (Option A′) are the **selected**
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

#### Open items

Added with the root-custody decision (design 10): the per-CA split thresholds
(proposed 8 holders, root 5-of-8, transport and admin 3-of-8 — open item 9 in
design 10) and the touch-gated signing-token import variant (assumption A21),
rejected by default in favour of RAM-only signing: importing would let the key
rest in a token between ceremonies.
