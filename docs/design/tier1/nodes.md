---
title: "Root of Trust: Tier 1 Nodes"
linkTitle: "Nodes"
weight: 2
---

Part of the [Tier 1 design](index.md). Section numbers are global across the
parts of the Root of Trust design.

### 4.3 TPM policy, unseal flow and node identity

**Policy** on the sealed U (per node) is the conjunction of:

- `PolicyPCR(7)`: Secure Boot policy unchanged.
- `PolicyAuthorize` over a **signed PCR 11 policy**: lanzaboote/systemd-stub UKI
  measurements (kernel, initrd, command line) must match a policy signed by the
  PCR-policy signing key (systemd-measure pcrsig). New NixOS generations are
  accepted without re-sealing when CI obtains a signed policy for their expected
  PCR 11; old vulnerable generations are rejected by key epoch or a revocation
  list in the policy.
- `PolicyPCR(14 = zeros)` **lock**: after unsealing, the service extends PCR 14,
  so any later unseal fails until the next reboot. PCR 14 is a
  **non-resettable** PCR: a resettable one (16, 23) would let any process that
  can open the TPM device reset the lock with `tpm2_pcrreset` and unseal again.
  It is used instead of PCR 15 because systemd extends PCR 15 during boot (e.g.
  the LUKS volume key via `tpm2-measure-pcr`, machine-id), which would make a
  "PCR 15 = zeros" policy fail on every boot. Nothing else in the boot chain may
  extend PCR 14 before the unseal step (shim measures MOK state there, so this
  holds only without shim; [Appendix A](../assumptions.md),
  [item A14](../assumptions.md)). The PCR is configurable per image
  (`trust.tpmUnseal.lockPcr`).

The lock prevents a second unseal of U from the TPM; it does **not** protect
against root on the running node, which can read the keyring from OpenBao's
memory ([2.3](../trust-model.md)).

PCR 0 and 2 are not used (firmware and option-ROM updates would brick unattended
recovery). If firmware integrity is required, add PCR 0 and re-run the per-node
delivery (4.5, steps 4-5) after each firmware update.

**Enrolment.** The installer makes the signing keys on the node and leaves the
public ones, with Microsoft's for signed option ROMs, on the boot partition.
`systemd-boot` enrols them into firmware in setup mode, without confirmation.
Whoever can write that partition while the firmware is in setup mode chooses the
keys, and the node runs what they signed. A passphrase typed on its console is
then theirs. A disk slot already bound to the TPM does not open for them, but at
the first boot there is none yet, and `trust-disk enroll` would bind to their
boot state. The window at installation asks for root on the installer or access
to the hardware; clearing the firmware's keys again reopens it.

**LUKS.** The whole root filesystem is one LUKS2 volume, unlocked in the initrd
(`trust.diskEncryption`). Secure Boot verifies the boot image, not the
filesystem it mounts, so an unencrypted root would let anyone holding the disk
change what a signed image starts, or copy the Secure Boot signing key.

The TPM slot is bound to `PCR 7` **and** `PCR 15 = zeros`, and the initrd
measures the volume key into PCR 15 (`tpm2-measure-pcr`, with
`systemd.tpm2_measured_os=1` on the signed command line). A running system
therefore cannot unseal the key again, and a substituted root volume leaves a
value in PCR 15 that the real disk's slot does not accept. The signed PCR 11
policy is added to the same slot once implemented.

Encryption protects a disk at rest; once unlocked, the volume key is in kernel
memory. Each volume also has a recovery passphrase held in the escrow set
([4.1](../tier0/index.md#escrow-set)).

**Boot flow:** OpenBao starts sealed; `openbao-unseal.service` runs before every
service that needs network or secrets: unseal the object, send U to `sys/unseal`
over the local Unix socket from stdin (never argv or the shell), extend PCR 14,
exit. The helper uses `mlock` and zeroizes memory. If the policy fails, the node
stays sealed and alerts; the other two keep quorum.

**Node identity.** Each Tier 1 node has a client certificate and OpenBao
listener/Raft certificates from the offline Bao transport CA (1 year, renewed in
the annual ceremony). The client key is generated **inside the TPM**
(non-duplicable) with a policy of `PCR 7 + signed PCR 11` (not the PCR 14 lock,
since runtime renewal needs it), used via a TPM PKCS#11 provider; the CSR is
signed by the transport CA on Tier 0 (`node-cert csr`, design 12.10). A root
process on a running node can still _use_ it, so the cert-auth role is narrow:
issue from `pki-etcd` and `pki-db`, role `node-<hostname>`, for that hostname
only. **No secrets in sops-nix**; it holds non-secret configuration only (any
age identity is sealed to the TPM under the same policy and unsealed in the same
early step before the lock).
