---
title: "Root of Trust: OpenBao Cluster"
linkTitle: "OpenBao"
weight: 1
---

Part of the [Tier 1 design](index.md). Section numbers are global across the
parts of the Root of Trust design.

### 4.2 The OpenBao cluster

- **Each cluster is initialised exactly once**, on `trust-node-01`, in the day-0
  ceremony. Nodes 2 and 3 join the Raft ring and never run `operator init`; all
  three use the **same** unseal key U.
- Seal: Shamir **1/1**. U exists only in the three TPMs and the escrow. The
  consequence must be stated plainly: **U can be obtained either from 3 of 5
  custodians or from any one node's TPM**, by booting a closure whose PCR 11
  policy is signed. Control of the PCR-policy signing key is therefore
  equivalent to the escrow quorum, and both get the same custody
  ([7.5](../administration.md)). A seal threshold with several keys per node
  would not change this, because every node must be able to unseal alone. If the
  deployed OpenBao offers a static-key seal or a PKCS#11 seal
  ([Appendix A](../assumptions.md), [item A2](../assumptions.md)), prefer it so
  the barrier key is wrapped by a key we control; with a network HSM use
  `seal "pkcs11"` and skip TPM delivery of U. With an auto-unseal seal,
  `generate-root` and rekey use **recovery keys**, not U: escrow the recovery
  keys 3-of-5 instead and adjust 4.5 and [7.4](../administration.md).
- Raft on local NVMe, TLS everywhere, Autopilot on, **hourly snapshots** to an
  off-cluster object-lock target. Snapshots are barrier-encrypted: restoring
  needs U from escrow.
- **Transit on the root has two uses, both platform-internal.** (1) KEK keys for
  approved platform consumers, today IAM (`transit-keystone/`, one policy per
  consumer, no cross-mount access); (2) one **seal key per downstream OpenBao
  cluster** (initially the KMS OpenBao), with a policy allowing `encrypt` and
  `decrypt` on that key alone. The KMS OpenBao nodes authenticate with a
  **periodic token** read from the transit seal configuration (Appendix A,
  [item A1](../assumptions.md): the transit seal takes a token, not an auth
  method).
  - One token per KMS OpenBao node, **period 7 days**, bound by policy to the
    seal key and by `token_bound_cidrs` to that node's address.
  - Delivered in a provisioning step, sealed to the node's TPM under the 4.3
    policy **without** the PCR 14 lock (the renewing agent must read it at
    runtime), and renewed by an agent well inside the period.
  - Consequence: root on a running KMS OpenBao node can use the seal key. This
    is no worse than root on that node already reading the unsealed KMS keyring,
    but seal-key use is audited and alerted ([7.7](../administration.md)) and an
    unexpected caller pages.
  - **Recovery:** a node offline for longer than 7 days, or whose token was
    revoked, gets a new token through a **light provisioning step**: two people
    (a KMS operator and a trust-plane admin), a ticket, a CI-applied token
    creation and a fresh TPM sealing on the node. No Tier 0 ceremony is needed.
    The old token is revoked first.

  No tenant or KMS-service key lives on the root.

**Runtime HSM.** Optional, for FIPS or an HSM-sealed barrier: a network HSM or
YubiHSM-class device without a touch policy; nothing at runtime needs a touch.
