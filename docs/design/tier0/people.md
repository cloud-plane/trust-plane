---
title: "Root of Trust: Tier 0 Custodians"
linkTitle: "Custodians"
weight: 3
---

Part of the [Tier 0 design](index.md). Section numbers are global across the
parts of the Root of Trust design.

### 4.1.3 Custodians and the manifest

The **Tier 0 custody document** (`tier0.json`, global) is read only by
`trust-ops-tier0`. There is one root for the whole root of trust, a transport CA
per site and an optional admin CA per env, so one document covers all of them. A
`custodians` pool defines each person once
`{name, fingerprint, armored OpenPGP encryption-subkey public key, card_serial}`;
the wrapping key is a **Tier 0** key, never a key that also wraps a Tier 1
unseal artifact. The `root`, every `envs.<env>.sites.<site>.transport` and every
`envs.<env>.admin` record is
`{threshold, passphrase_layer, holders[{name, piv_object?}]}`: CA records
reference pool members by name, so the same people can serve several CAs with
their own subset and threshold, and the PIV object is per CA (derived from the
CA, with an optional per-holder override) because one card carries one object
per share. An env has at least one site and each site a `transport`; `admin` is
optional (design 12.9). A **card policy**
`{touch: off|on|fixed, min_pin_retries: 1..3}` states what a share card must be
set to: on the `root` record for the root, on `envs.<env>` for that env's CAs
(not on the CA records). The root and `prod` must declare one with touch `on` or
`fixed`; `dev` and `stage` default to touch `off`, one retry. The OpenPGP applet
always asks for the PIN, so the PIN part of the policy is how many tries must
remain. The tool refuses a card weaker than the policy before it sends the card
a PIN or a share (A18).

Fingerprints are **unique** within a set — that is what makes
artifact-to-operator assignment deterministic given the server's ordered
fingerprint echo — and `roster validate` rejects duplicates, malformed or
non-hex entries. For Tier 0 it also rejects: a threshold below 3 for any CA; a
root threshold below any sub-CA's; a threshold above the holder count; a holder
that is not in the pool or is listed twice; a PIV object reused for another CA
on the same card; an env without a site; a site without a transport CA or a PIV
object for it; and it warns on a custodian who holds no share and when the
surviving cards for a CA minus its threshold fall below 1 (the re-share
trigger). The whole document is validated whatever env a run selects.

**Disjointness across the split.** The offline tool never sees the Tier 1
manifests, so each site's `roster export-operators` writes a version-1 export of
`{name, fingerprint, card_serial}` per operator, and
`trust-ops-tier0 roster validate` rejects a person, fingerprint or card serial
present in both sets; the exports are the `*.json` files of the ceremony
directory's `tier1/` (nothing else may be in it). A ceremony that precedes every
operator passes `--no-tier1-exports`; it is audited and refused when exports
exist. The other way, `trust-ops-tier0 roster export-custodians` writes the
custodians' identities and the exceptions, committed as `custodians.json` beside
the roster, and `roster validate`, `roster export-operators` and `ceremony init`
apply the same rule to it (`--no-custodians` for a site with no Tier 0). That
check catches a mistake early; operators can edit the file, so the offline one
remains the control. An explicit `overlap_exceptions` entry with a reason (in
the Tier 0 document; small teams, design 10 item 7) allows one person in both
sets and raises an audit warning; a shared fingerprint or card is rejected even
then, because that person holds **two physical cards, one per tier** (a card has
one OpenPGP decryption key and the two tiers must not share it). A per-CA
`passphrase_layer` flag (default false) enables the optional ceremony passphrase
layer ([4.1.2](custody.md)). The runbook's age/PIV binding stays available as a
secondary anchor, design 12.8.
