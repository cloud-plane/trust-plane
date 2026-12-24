---
title: "Root of Trust: Tier 0 Ceremonies"
linkTitle: "Ceremonies"
weight: 4
---

Part of the [Tier 0 design](index.md). Section numbers are global across the
parts of the Root of Trust design.

### 4.1.4 Ceremonies, the ceremony directory and audit

Root and shares are used only in scheduled or pre-approved
ceremonies (annual intermediate signing, transport CA renewal,
rollover, restore drill, emergency recovery). Each ceremony has a script in the
repository, an approved ticket, a witness who is not the officer, all required
custodians, a reproducibly built live ISO hash-verified by two people, an
air-gapped machine, recorded video and a signed transcript. Media custody is
logged (tamper-evident bags, two-person safe access, shares at separate
sites); under the selected Option A′ ([4.1.2](custody.md)) the custody unit is each
share card — cards at separate sites, PINs only in the holder's memory
(never recorded); Tier 0 custodians (eight proposed; root 5-of-8, transport
CA 3-of-8) are a **different set of people, with
different cards, from the Tier 1 operators** (an explicit exception for small
teams means two physical cards, [4.1.3](people.md)); the card holds the
wrapped-share objects (PIV) *and* the Tier 0 OpenPGP key that decrypts them, so
reconstruction needs the quorum of holders present, decrypting on-card with
their PINs, and every read is hash-attested (object and plaintext share).
Provisioning generates the OpenPGP decryption key on-card, requires touch on
it (A18, A23) and sets unique non-default PINs per card (factory defaults are
unacceptable); a locked-out card counts as a dead card (lockout handling lives
in the ceremony script) and a refresh
is a re-share (re-import) ceremony, not a rekey. Shares are verified
annually; a leaving or demoted custodian
triggers re-splitting within 30 days. Admin enrolment is a light ceremony with
two approvals and in-person token provisioning: the card generates its keys and
self-signs its certificate, which a reviewed roster change pins (design 12.9);
under the admin-CA hardening the admin CA signs the CSR in a Tier 0 signing
session with its custodian quorum ([4.1.1](hierarchy.md)).

#### Commands

**Tier 0 (`trust-ops-tier0`, offline):**

- `ca init --ca root|transport|admin` — generate the CA keypair in memory (page
  locking belongs to the host-hardening module; until it lands the host check
  refuses swap and core dumps), split it per that CA's roster entry, PGP-wrap
  each share to the holder's **Tier 0** key with `gpg` and stage it with `card
  write`; the root self-signs, a transport or admin CA emits a CSR for the
  root; a CA that sets
  `passphrase_layer` is refused, the layer not being built.
- `ca sign --ca root|transport|admin` — reconstruct only the named CA's key (the root only for the
  annual CA and intermediate signing), verify the quorum and the artifact hash
  against the ticket, validate the CSR against the roster and policy, sign in
  process, zeroize ([4.1.1](hierarchy.md)).
- `card write` / `card read` / `card attest` — PIV data object staging, the
  **primary** path for all Tier 0 CA shares ([share custody](custody.md)):
  `write` imports a file into the object and reads it back; `read` exports the
  object to a file, still wrapped (only `ca sign` decrypts a share); `attest`
  checks the object's hash.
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
  recorded in the audit header.
- `env check` — the host environment check alone ([4.1.5](host.md)).
- `verify` — check a ceremony directory with no card (below).

The audit file format is shared with Tier 1
([12.3](../operator-tooling.md)).

#### Ceremony directory and verification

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
tree: the cards are the resting place of key material ([4.1.2](custody.md)), a copy in
git history cannot be taken back, and the record already names each share's
hash. The tool keeps no copy off the cards. Audit entries name files
relative to the directory, so a log carries no host path. Each run's header
names the run before it (`prev_run`) and that run's last hash (`prev_run_head`),
so the files form one chain and a removed run shows. A run holds the audit
directory to itself, so two on one host cannot fork it. Records name the build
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
`ca sign` requires that head, so a clone that is behind signs nothing: ceremonies
do not run in parallel.
It proves the tree agrees with itself and its log; that the ceremony happened as the log says is what
the witnesses are for.

**Provenance.** A ceremony reads its inputs from one `--ceremony-dir`:
`tier0.json`, `tier1/*.json` and `audit/`. The shipped Tier 0 binary refuses
to start without `--manifest-sha256` (the operators compare the printed hash
with the signed commit), without an export (unless
told `--no-tier1-exports`) and without `--actor`
(every run with an actor writes its audit file; a dev build alone may run
`--degraded` without them); the audit
header records the sha256 of the document and of every export, and each input
is also recorded as a `file_transfer` entry (design 12.3). The verdict is the
`roster_validate` entry.
