---
title: "Root of Trust: Unseal Security Models"
linkTitle: "Unseal models"
weight: 11
---

Part of the [Root of Trust](../) design. Section numbers are global across the
parts of this design.

## 11. Unseal security models

This part analyses the security models for auto-unsealing the root OpenBao and
compares the options. The normative seal for the trust plane is
[4.2](../building/) and [4.3](../building/); this section explains _why_ that
seal, the security impact of each option, and what each does and does not stop.
It is decision support, not a new requirement: nothing here overrides
[4.2](../building/) without a recorded decision ([10](../decisions/)).

Four options are compared:

- **A. U sealed in every node's TPM** — the current design.
- **B. Shared network HSM** — `seal "pkcs11"` against one network HSM.
- **C. Physical HSM in every node** — a per-node YubiHSM-class device.
- **D. Manual unsealing** — a human enters the unseal key at boot.

### 11.1 The constraint: a trilemma

Auto-unseal of a root of trust is bounded by three properties, of which **at
most two** can hold at once:

1. **Unattended reboot** — the cluster unseals itself after a power cycle or
   crash with no human present (design goal 2).
2. **No master secret on the node** — the unseal key U, or the barrier key that
   wraps it, is not recoverable from the node's disk, TPM or an attached device
   by someone who merely possesses the node.
3. **No runtime network dependency** — unsealing needs no other service to be
   reachable, so it works during a full outage.

The three cannot all hold:

- Unattended + no master secret on the node ⇒ the key must arrive from somewhere
  at boot without a human and without being stored locally ⇒ it comes over the
  **network** ⇒ drops (3). A network-bound unseal "breaks unattended recovery"
  ([10](../decisions/)); a restarting node then waits for the remote service
  ([8.1](../resilience/)).
- Unattended + no network dependency ⇒ the key must be **local** to the node ⇒
  drops (2).
- No master secret on the node + no network dependency ⇒ a human must supply it
  at boot ⇒ drops (1).

The root also cannot be sealed by another OpenBao: that sealer would itself be
the root (infinite regress). So the options below differ in _which_ property
they sacrifice and in _where_ a local anchor lives, not in escaping the
trilemma.

A second invariant runs through every option and is worth stating up front:
**none of them contains runtime root on a running node**
([2.3](../trust-model/)). Whatever seal is chosen, once OpenBao is unsealed its
keyring sits in process memory, and a root process there can read or use it. The
seal decides what an _outside_ attacker (theft, disk, blob, network) gets and
which trilemma property is dropped — not whether a compromised node is fatal.
Runtime root is met with prevention and detection ([7](../administration/)),
never by the seal itself.

### 11.2 Option A — U sealed in every node's TPM (current)

**Model.** Each Tier 1 node holds the same unseal key U, sealed in its TPM under
a policy of PCR 7 (Secure Boot) plus the signed PCR 11 policy, with a PCR 14
runtime lock ([4.3](../building/)). U is additionally escrowed 3-of-5 offline
([4.5](../building/)). At boot `openbao-unseal.service` releases U from the TPM,
unseals OpenBao over the local unix socket, then extends PCR 14 so no process
can re-release U until the next reboot.

**Trust anchor.** The node's TPM plus its measured-boot state. Possession of a
node booted into an accepted closure is possession of U.

**Security implications — "U in TPM", explicitly.**

- **What U is.** U is a Shamir **1/1** unseal key: a single secret that decrypts
  the OpenBao barrier. The **same** U is sealed in all three node TPMs and split
  3-of-5 into escrow ([4.2](../building/), [4.5](../building/)). There is no
  per-node partial share.
- **Blast radius.** Because U is shared, compromising **any one node** (or the
  escrow quorum) yields the unseal secret for the **whole cluster**, not just
  that node. A per-node multiple-key threshold does not help: "every node must
  be able to unseal alone" ([4.2](../building/)). The trust plane has no
  per-node isolation — one U binds them all.
- **Hardware binding (EK).** U reaches a TPM only through an EK-bound credential
  (`tpm2_makecredential` against that node's verified EK; the node runs
  `tpm2_activatecredential`, recovers U in RAM and immediately seals it — only
  the sealed blob touches disk) ([4.5](../building/) step 4). Enrolment verifies
  the EK chain to the vendor and matches the fingerprint against the receiving
  inventory, "which prevents a rogue machine from receiving U"
  ([4.5](../building/) step 1). The sealed blob on disk is bound to that TPM and
  its PCR policy, so **disk theft or blob exfiltration yields nothing** without
  the physical TPM in an accepted PCR state.
- **Policy binding (PCR).** U is sealed under
  `PCR 7 + signed PCR 11 + PCR 14 = zeros` ([4.3](../building/)). An attacker
  who boots a **malicious or custom closure** to dump U cannot: PCR 11 will not
  match the signed policy (and PCR 7 may not match). Extraction therefore
  requires booting an **accepted closure** — the signed PCR-11 policy is the
  gate that turns "physical access" into "physical access **plus** an
  authorisable boot".
- **Runtime lock (PCR 14).** After unseal the service extends PCR 14, so **no
  process can release U again** until the next reboot ([4.3](../building/)).
  This stops a trivial re-unseal by malware, but it does **not** protect the
  already -released keyring in OpenBao's memory.
- **Runtime root (the residual).** A root process on a running, accepted-boot
  node reads the keyring from OpenBao memory — "equals full trust-plane
  compromise" ([2.3](../trust-model/), [4.3](../building/)). The same root can
  also _use_ the node's TPM-resident client key ([4.3](../building/)) and the
  LUKS volume key is in kernel memory once unlocked ([4.3](../building/)). The
  TPM lock, signed PCR 11 and EK binding do not contain this; prevention
  (immutable NixOS, no standing interactive root, allowlisted sudo,
  hardware-token admins, signed closures) and detection are the only defences.
- **Custody dependencies.** Option A is only as strong as two escrow-grade
  custody chains: the **3-of-5 escrow shares** of U ([4.5](../building/) step 3)
  and the **PCR-policy signing key**, which is "equivalent to the escrow quorum"
  because its holder can sign a closure that releases U on any node
  ([4.2](../building/), [7.5](../administration/)). Suspected compromise of
  either triggers a rekey of U ([8.3](../resilience/)).
- **Detection.** Unseal events, TPM/PCR failures, `generate-root` and
  root-policy token use, and every PCR-policy signature (with the closure hash)
  are alerted ([7.7](../administration/)); auditd watches `/var/lib/trust` (the
  sealed-dir) and privileged execs. Detection is not containment, but
  unauthorised unseal attempts and signing-key use are visible.
- **Net — stops vs does not stop.** Stops: offline disk theft (LUKS plus a
  TPM-bound blob), a tampered boot chain (PCR 7 plus signed PCR 11), a runtime
  re-unseal (PCR 14 lock), and receipt of U by a rogue TPM (EK binding and
  verification). Does **not** stop: runtime root on a living node (uncontained),
  and it does not remove "U obtainable from any one node's TPM"
  ([4.2](../building/)) — it raises the bar to "accepted closure **and** a way
  to run as root on it", which the hardening is designed to make hard but cannot
  make impossible.

**Operational.** Unattended: yes. Network dependency: none. On-node master
secret: yes (U in the TPM).

**Trilemma.** Sacrifices (2); keeps (1) and (3) — the only option that does.

**Open work.** The signed PCR 11 policy and an mlock/zeroize unseal helper are
not yet implemented ([ROADMAP](../ROADMAP.md)); until they land the barrier is
plain PCR 7, weaker than intended — in particular the "accepted closure" gate
above is not yet enforced, so today physical access plus a matching PCR 7 is
closer to extracting U than the design intends.

### 11.3 Option B — shared network HSM (`seal "pkcs11"`)

**Model.** The root OpenBao seals with a PKCS#11 key on a shared **network
HSM**; the barrier key is wrapped by an HSM key that never leaves the device,
and TPM delivery of U is skipped ([4.2](../building/)). At boot the node
authenticates to the HSM and the HSM unwraps the barrier.

**Authentication — the deciding factor.** The node must prove itself to the HSM
without a human:

- _PIN_: a reusable secret that must reside on the node (file or environment).
  This is strictly worse than option A — it places a stealable credential on
  disk and still does not remove the master key from OpenBao memory.
- _TPM-bound client certificate_: the node authenticates with a certificate
  whose key is generated inside the TPM, non-duplicable, unlocked by PCR 7 plus
  signed PCR 11 ([4.3](../building/), [item A16](../assumptions/)). No reusable
  secret on disk; the credential is the TPM itself.

**Trust anchor.** The network HSM (holds the master key, non-exportable) plus,
for certificate auth, each node's TPM.

**Security implications.**

- **Blast radius (shifted, not removed).** The master key lives **only** in the
  HSM, so "U in every TPM" disappears: a node no longer carries decryption
  material for the cluster. Compromise moves from "any of three nodes" to "the
  HSM" — fewer, harder targets, but **total** compromise if the HSM or its admin
  path falls, since it also seals the downstream KMS OpenBao
  ([4.2](../building/)).
- **Theft and offline attacks.** Stealing a node yields only its TPM-bound
  client certificate (non-exportable), **not** the master key. This is a genuine
  improvement over A's "any node ⇒ U". The HSM can additionally bind key use to
  source address (`token_bound_cidrs`-style, as the KMS seal tokens already do —
  [4.2](../building/)), so a node stolen or relocated cannot authenticate from
  elsewhere.
- **Hardware-enforced quorum and audit.** M-of-N authentication makes two-person
  control over key use and ceremonies a property of the device, not just policy
  ([7.5](../administration/)); seal-key use is audited, rate-limited and
  alerted, with unexpected callers paging ([4.2](../building/),
  [7.7](../administration/)).
- **Runtime root (still uncontained).** A root process can _use_ the TPM-bound
  certificate to authenticate and trigger an unwrap, putting the master key in
  OpenBao memory to read ([2.3](../trust-model/), [4.3](../building/)). The HSM
  changes what an outside thief gets; it does not contain a compromised node.
- **Network dependency is a new attack surface.** The unseal path crosses the
  network: it must be mutually authenticated (mTLS), and an HSM outage or DoS
  means restarting nodes cannot unseal ([8.1](../resilience/)). This drops
  trilemma (3) and adds a surface A does not have.
- **Custody.** The HSM becomes crown-jewel infrastructure: high availability,
  physical and logical custody, M-of-N admin, firmware integrity. The recovery
  model also changes — an auto-unseal-style seal uses **recovery keys** for
  `generate-root` and rekey rather than U, and escrow moves to those recovery
  keys ([4.2](../building/)).
- **Compliance upside.** A PKCS#11 barrier on a validated HSM narrows the
  crypto-inventory gap where the in-memory Transit KEK is otherwise outside the
  validated boundary ([9](../crypto-inventory/)).
- **Net — stops vs does not stop.** Stops: master-key replication into node
  TPMs, offline theft of the master key, and (with CIDR binding) replay from
  another host; adds hardware-enforced quorum, audit and a FIPS path. Does
  **not** stop: runtime root, and it introduces a network dependency, an HSM
  single-point-of- total-compromise, and a changed recovery/escrow model.

**Operational.** Unattended: yes (certificate auth). Network dependency: the
HSM. On-node master secret: no.

**Trilemma.** Sacrifices (3); keeps (1) with certificate auth and (2).

**Assumptions.** [Item A2](../assumptions/) (PKCS#11 seal availability and the
resulting recovery-key model) and [item A16](../assumptions/) (TPM PKCS#11
provider with a PCR policy) are unverified.

### 11.4 Option C — physical HSM in every node (YubiHSM)

**Model.** Each node carries its own YubiHSM-class USB HSM holding the unseal
material or the barrier-wrapping key. There is no shared network device, so
unsealing is local. A runtime HSM must have **no touch policy** — "nothing at
runtime needs a touch" ([4.1](tier0/index.md)) — so the device is configured for
unattended use.

**Trust anchor.** The per-node HSM, a dedicated tamper-resistant device bound to
the node it is installed in.

**Security implications.**

- **Device class.** A certified, tamper-resistant secure element rather than a
  general-purpose motherboard TPM; keys are non-exportable from the device.
- **Blast radius (can improve, by keying).** If each node's HSM holds a
  **per-node** credential or wrap, compromising one node yields only that node's
  material — a smaller blast radius than A's shared U, which A cannot offer
  because "every node must be able to unseal alone" ([4.2](../building/)). If
  instead the HSM holds the shared barrier wrap, compromise equals the master
  key (as A). The security benefit is therefore conditional on per-node keying.
- **Still a local anchor.** The HSM is physically at the node (USB), so stealing
  the node steals the HSM. Trilemma (2) is dropped exactly as in A; C does not
  achieve "no master secret on the node".
- **Removable-device surface.** For unattended use the HSM must be **no-touch**
  ([4.1](tier0/index.md)), so an attacker with physical access to the USB port
  can drive it — bus probing, tampering, or substitution with an enrolled clone.
  A soldered TPM is harder to remove or attack than a USB token, so C **adds** a
  physical surface that A does not have.
- **Supply chain and custody.** Every YubiHSM must be procured, authenticated
  (counterfeit risk), enrolled (analogous to EK verification,
  [4.5](../building/) step 1), inventoried and custody-tracked — per-node
  operational overhead and a counterfeit/tamper vector.
- **Runtime root (still uncontained).** Root on a running node can use the HSM
  key, since the device performs operations on the node's behalf
  ([2.3](../trust-model/)).
- **Net — stops vs does not stop.** Stops: general-purpose-TPM exfiltration (via
  a dedicated tamper-resistant device), and — with per-node keying — limits a
  single node's compromise to that node; keeps unsealing network-free. Does
  **not** stop: it remains a local anchor, does not contain runtime root, and
  adds a removable USB surface, supply-chain risk and per-node cost.

**Operational.** Unattended: yes (no-touch). Network dependency: none. On-node
master secret: yes (local HSM).

**Trilemma.** Sacrifices (2), like option A — a per-node device is a local
anchor. It differs from A only in the _device_ (dedicated HSM versus TPM),
trading A's zero extra hardware for cost, supply chain and a physical/USB
surface, and (if keyed per node) a smaller blast radius. It does not escape the
trilemma.

**Assumptions.** YubiHSM no-touch operation and the supply-chain and enrolment
story would each need verification; this option is not part of the current
design.

### 11.5 Option D — manual unsealing

**Model.** No auto-unseal. At boot a human enters the unseal key (Shamir shares)
to unseal each node, or a quorum to bring the cluster up.

**Trust anchor.** Offline escrow shares held by custodians; nothing on the node
releases the key automatically.

**Security implications.**

- **No automated release.** Nothing on the node releases U; a human must enter
  shares at boot. This is the **strongest posture against automated and offline
  theft**: a stolen node, stolen disk or stolen TPM blob cannot unseal without
  custodians present.
- **Inherent quorum and two-person control.** Unsealing requires M-of-N
  custodians physically present in a ceremony ([7.6](../administration/)), so
  quorum/two-person control is inherent to the operation rather than layered on
  top of it (contrast A, where the signing key and escrow are custodied but the
  unseal itself is automatic).
- **The escrow shares are the target.** Security reduces to protecting the
  3-of-5 shares ([4.5](../building/) step 3) held by five custodians at separate
  sites, in tamper-evident custody with logged access
  ([7.6](../administration/)). Shares at or above threshold leaking ⇒ rekey
  ([8.3](../resilience/)).
- **Human and ceremony surface.** Ceremonies attract social engineering, coerced
  or colluding insiders and process failure. Mitigations are procedural — a
  witness, recorded video, signed transcript, reproducibly built ISO verified by
  two people, annual share verification, re-split within 30 days of a custodian
  leaving ([7.6](../administration/)) — and procedure can fail under stress.
- **Not unattended (an availability–security tension).** Breaking goal 2 means
  every reboot, crash recovery or power event needs custodians on site. During
  an incident the pressure to restore service can drive rushed or weakened
  ceremonies, and availability is simply lost until people arrive. Adopting D as
  an operating mode means accepting exactly this tension (see Role below).
- **Runtime root (still uncontained).** Once a human has unsealed a node, its
  keyring is in memory exactly as under the automatic options; runtime root is
  fatal here too ([2.3](../trust-model/)).
- **Net — stops vs does not stop.** Stops: any automated or theft-driven unseal
  (the strongest offline posture) and bakes in quorum. Does **not** stop: it is
  not unattended (sacrifices availability), does not contain runtime root, and
  concentrates risk in human, ceremony and media custody.

**Operational.** Unattended: no. Network dependency: none. On-node master
secret: no (the shares are offline).

**Trilemma.** Sacrifices (1); keeps (2) and (3).

**Role.** The recovery and fallback baseline — and, by recorded decision
([10](../decisions/)), a supported opt-in operating mode: a site may set
`trust.tpmUnseal.enable = false` and run D as its primary model. The module
boundary makes the two modes disjoint: with the flag off there is no sealed
blob, no `openbao-unseal.service` and no PCR-14 lock; OpenBao boots sealed and
stays sealed until operators submit M-of-N shares per node; and a re-sealed node
(service restart, kernel update) unseals again in place — recovery is a
ceremony, not a reboot. The cost is the trilemma's first property: no unattended
reboot. Fleets running D therefore put every reboot — planned or automated —
behind operators: automation that can reboot (rollouts, kernel updates) gates
the reboot on an explicit operator ack
([operator unseal](../development/operator-unseal.md)).

**In practice — distributed operator unseal.** Running option D with M
geo-separated operators means rekeying the seal from 1/1 to **M-of-N**, so each
operator submits one share to `sys/unseal` and OpenBao combines server-side (a
1/1 seal would force client-side reconstruction of U on one machine — a single
point). Each share is protected at rest by the operator's YubiKey (touch+PIN),
stacking with the Shamir quorum. `sys/unseal` is unauthenticated while sealed,
so it must stay inside the management/admin perimeter; under the
no-SSH-forwarding baseline the submission travels VPN-direct or through a
bastion relay, and the plaintext share briefly touches the operator laptop (and,
without a direct route or a blind TLS relay, the bastion too). The operational
procedure, transport options and a Rust helper are in the development guide's
[operator-unseal runbook](../development/operator-unseal.md).

### 11.6 Comparison

| Dimension                      | A — U in every TPM                                    | B — shared network HSM                          | C — per-node YubiHSM                         | D — manual unseal                             |
| ------------------------------ | ----------------------------------------------------- | ----------------------------------------------- | -------------------------------------------- | --------------------------------------------- |
| Master key lives in            | each node's TPM + escrow                              | the network HSM                                 | each node's HSM                              | offline escrow shares                         |
| On-node master secret          | yes (TPM)                                             | no (node holds a cert)                          | yes (local HSM)                              | no                                            |
| What a stolen node yields      | U, given an accepted boot **and** root                | only a TPM cert (master key stays in HSM)       | that node's HSM material (per-node if keyed) | nothing without custodians                    |
| Blast radius of one compromise | whole cluster (shared U)                              | the HSM = everything it seals                   | one node, **if** keyed per node              | requires a quorum                             |
| Custody dependencies           | escrow shares + PCR-policy signing key                | HSM + recovery keys                             | per-node HSMs + supply chain                 | escrow shares + custodian integrity           |
| Unattended reboot              | yes                                                   | yes (cert auth)                                 | yes (no-touch)                               | **no**                                        |
| Runtime network dependency     | none                                                  | HSM must be reachable                           | none (local)                                 | none (local)                                  |
| Runtime root contained         | no ([2.3](../trust-model/))                           | no                                              | no                                           | no                                            |
| Extra hardware / infra         | none (TPM present)                                    | network HSM + HA + custody                      | per-node HSM + supply chain                  | none (process)                                |
| Recovery model                 | escrow 3-of-5 U                                       | recovery keys / HSM admin ([4.2](../building/)) | per-node re-enrol                            | escrow ceremony (native)                      |
| Trilemma property dropped      | (2) no on-node secret                                 | (3) no network dependency                       | (2) no on-node secret                        | (1) unattended                                |
| Key assumptions                | A14, A15                                              | A2, A16                                         | YubiHSM no-touch, supply chain               | —                                             |
| Status                         | **chosen** ([4.2](../building/), [4.3](../building/)) | considered fallback                             | not adopted                                  | recovery/fallback ([7.4](../administration/)) |

The read-across: **A** keeps unattended, network-free unseal and pays with a
shared U in every TPM, mitigated by EK/PCR binding, the lock and escrow-grade
custody of the signing key. **B** removes the shared U but pays with a network
dependency and an HSM that is a single point of total compromise. **C** buys a
stronger device and (optionally) a per-node blast radius but stays a local
anchor and adds a removable/supply-chain surface. **D** is the theft-resistant
extreme that gives up unattended operation. None contains runtime root.

### 11.7 Relation to the current design

The trust plane uses **option A** ([4.2](../building/), [4.3](../building/))
because it is the only option that keeps both unattended reboot and no runtime
network dependency. Its cost — U resident in every node's TPM — is stated
plainly in [4.2](../building/) and mitigated, not eliminated, by:

- the signed PCR 11 policy, so releasing U also requires a closure the
  PCR-policy signing key authorises ([4.3](../building/), open item 1 in
  [10](../decisions/), [item A15](../assumptions/));
- escrow-grade custody of the PCR-policy signing key, equivalent to the escrow
  quorum ([7.5](../administration/));
- the 3-of-5 escrow and the rekey path ([4.5](../building/),
  [8.3](../resilience/));
- the PCR 14 lock, which stops a running process re-releasing U
  ([4.3](../building/)).

Options B and C each drop a different trilemma property (network dependency, or
remain a local anchor with more hardware), and option D is supported as an
opt-in operating mode for sites that accept the loss of unattended reboot
([10](../decisions/)), while remaining the recovery baseline for everyone else.
A site moving off option A needs exactly that recorded decision, and it changes
the recovery and escrow model described in [4.2](../building/) and
[7.4](../administration/).
