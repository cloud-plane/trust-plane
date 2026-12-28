---
title: "Root of Trust: Day-0 Ceremony"
linkTitle: "Day-0"
weight: 4
---

Part of the [Tier 1 design](index.md). Section numbers are global across the
parts of the Root of Trust design.

### 4.5 Day-0 provisioning ceremony

Run once per site, with the ceremony tool (audited program in the repository,
not ad-hoc shell), from the admin workstation that colmena also uses, with three
nodes booted into their signed closure:

1. **Enrol hardware.** Read each TPM's EK public key and certificate; verify the
   chain to the vendor and compare the fingerprint with the inventory recorded
   at receiving. This prevents a rogue machine from receiving U.
2. **Initialise OpenBao once** on node 1 (`-key-shares=1 -key-threshold=1`). U
   and the initial root token exist only in the tool's memory.
3. **Escrow U.** Split 3-of-5 for five custodians on offline media; verify by
   reconstructing from three shares before continuing.
4. **Deliver U to each TPM.** `tpm2_makecredential` against each node's verified
   EK and the name of a node-created attestation key; the node runs
   `tpm2_activatecredential`, recovers U in RAM and **immediately seals it
   locally** under the 4.3 policy. Only the sealed blob reaches disk. The same
   EK-bound delivery is the recommended pattern wherever a secret must reach
   several TPMs.
5. **Unseal and join** nodes 2 and 3.
6. **Enable two audit devices**, so the rest of the ceremony is logged in
   OpenBao. Steps 1-5 happen before any audit device can exist; their audit
   record is the ceremony transcript and video ([7.6](../administration.md)),
   which must cover every command and output of those steps except the secret
   values themselves.
7. **Bootstrap configuration:** cert auth, the CI role, admin roles bound to
   admin certificates, mounts, `pki-*` intermediates including `pki-operators`
   (CSR to Tier 0 for signing), Transit keys (keystone KEK, KMS seal key) and
   their policies, rate-limit quotas, minimal policies. CI applies further
   configuration from the repository afterward.
8. **Revoke the root token.** The tool zeroizes memory and exits.
