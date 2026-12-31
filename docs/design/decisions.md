---
title: "Root of Trust: Decisions and Open Items"
linkTitle: "Decisions"
weight: 10
---

Part of the [Root of Trust](../index.md) design. Section numbers are global
across the parts of this design.

## 10. Decisions and open items

### Resolved

- Root OpenBao Transit serves platform consumers and seals the KMS OpenBao;
  tenant key custody is the KMS OpenBao behind the KMS service (D3).
- IAM depends only on the trust plane, not on any KMS component (D6).
- Direct users of the root are the trust plane, IAM and the KMS OpenBao; other
  control-plane services are exceptions only, under the direct-consumer register
  (rule [2.2.7](trust-model.md)).
- Learners get the DEK in two phases: decrypt-only Transit on Tier 2-baseline
  hosts first, leader-side rewrap with no root access later
  ([5.3](identity-perimeter.md)).
- The post-unseal TPM lock uses PCR 14 (non-resettable, unused by systemd), not
  PCR 15 or the resettable PCR 23 ([4.3](tier1/nodes.md)).
- Operator-driven unseal (design 11 option D) is a supported opt-in operating
  mode: a site may disable the TPM path (`trust.tpmUnseal.enable = false`) and
  unseal per node with M-of-N operator shares, sacrificing unattended reboot by
  design; TPM auto-unseal (A) remains the baseline default
  ([4.3](tier1/nodes.md), [11.5](tier1/unseal.md)).
- The SPIRE VM attestor's dependency on IAM is the single, scoped exception to
  rule [2.2.1](trust-model.md) (rule [2.2.3](trust-model.md)).
- KMS OpenBao seal tokens: per node, 7-day period, re-provisioned by a
  two-person light step ([4.2](tier1/openbao.md)).
- The Tier 0 root CA key is Shamir-split (M-of-N, proposed 5-of-8), each share
  PGP-wrapped to the holder's roster Tier 0 OpenPGP key, and only the ciphertext
  lives **on** the custodians' YubiKeys — as a PIV data object next to that
  holder's OpenPGP decryption key (design 4.1 Option A′, design 4.1.4
  `card write|read|attest`, design 12.7): nothing is ever written to paper,
  files or disk, and the recombined key exists only in ceremony RAM (zeroized,
  swap off) at signing time, re-attested per object. Secrecy does not ride on
  unverified firmware object gating (A17): an unprotected export yields
  ciphertext only, and decryption needs the holder's card and OpenPGP PIN. Loss
  below threshold is a new root ceremony plus dual-trust rollover
  ([8.1](resilience.md), [8.2](resilience.md)).
- Unseal shares stay PGP-wrapped by OpenBao (design 12.7) and are stored
  externally by the operators, decryptable only with their YubiKey
  ([12.3](tier1/cli.md)); card-held custody **of the unseal artifacts** remains
  a contingency, not adopted — the `card` commands are adopted for the root
  shares (Option A′), with assumptions A17–A20 and A23 as their pre-ceremony
  verification set (A19, A22 and A23 gate; A17/A18 harden).
- The Bao transport CA uses the same Option A′ custody as the root, with its own
  split and threshold (proposed 3-of-8); Tier 0 custodians and Tier 1 operators
  are disjoint sets, one physical card per tier ([4.1](tier0/index.md),
  [12.5](tier1/cli.md), [12.10](tier1/operator-access.md)).
- Operators reach OpenBao by VPN-direct HTTPS; no SSH tunnelling and no custom
  relay; `bastionSources` (SSH) is split from `apiSources` (API)
  ([12.9](tier1/operator-access.md)). The **baseline** sends `init` and `unseal`
  to the ordinary listener with no client certificate: the share is the
  credential for `unseal`, and `init` is protected by race detection (a node
  found already initialised is rebuilt). The operator's PIV 9a certificate is
  self-signed on the card and pinned in the roster, in OpenBao cert auth and in
  etcd/Patroni trust; there is no admin CA.
- A second, operator-only listener that requires a pinned operator certificate
  while sealed is an **optional hardening**, off by default, enabled per
  deployment. An offline admin CA that signs the operator certificates is the
  documented **next hardening**, not built; it trades one more CA key and
  custody for enrolment without a node configuration deploy
  ([12.9](tier1/operator-access.md)).
- A ceremony passphrase layer on offline CA keys (design 4.1) is an **optional
  hardening**, not the default: a deployer may enable it per key where the split
  threshold is low; the cost is a second custody item (the passphrase held by a
  separate role) and a recorded exception to "nothing is ever written down" if
  it is kept on paper.
- A site is one SPIFFE trust domain inside an env, with its own CAs and its own
  Tier 1. Sites federate; the env suffix is a name only
  ([13.1](tier1/federation.md)).
- etcd and PostgreSQL have their own self-signed CAs per site, `pki-etcd` and
  `pki-db`, and no verifier is meant to anchor at the offline root
  ([13.5](tier1/federation.md)).
- SPIRE registration entries are declared in git and applied by the site's own
  reconciler, not by `spire-controller-manager` ([14](tier1/spire.md)).
- A shared Kubernetes seed cluster has its own SPIRE and trust domain outside
  the root of trust, and only IAM trusts it ([5.4](identity-perimeter.md)).

### Boot chain options

Open item 1 depends on the boot chain. lanzaboote is the working assumption; it
is documented as experimental, so the alternatives stay on the table until it
passes the gate below. The table is from general knowledge and has not been
verified against the chosen versions.

| Option                                                             | Approach                                                      | Strengths                                                  | Weaknesses                                                                                             |
| ------------------------------------------------------------------ | ------------------------------------------------------------- | ---------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| lanzaboote (current)                                               | NixOS-native Secure Boot, signing on the host                 | Best NixOS integration; generations stay cheap             | Experimental; stub is not a full systemd-stub UKI; signing key on the host; `.pcrsig` support unproven |
| systemd-boot + signed UKIs (fallback)                              | Build UKIs with `ukify`, sign, measure with `systemd-measure` | Upstream systemd path; signed PCR 11 policy is first-class | Thinner NixOS support; large images on the ESP limit rollback depth                                    |
| Signed UKIs from a CI/HSM signing host                             | Same as above, but built and signed off-host                  | Signing key never on a node; best fit for a root of trust  | Own pipeline to maintain; nodes cannot build their own generations                                     |
| GRUB with Secure Boot                                              | Signed shim and GRUB                                          | Mature; wide hardware support                              | Weaker measured-boot story; larger attack surface                                                      |
| `systemd-pcrlock`                                                  | Policy follows the TPM event log instead of fixed PCR values  | Tolerates firmware and boot-order changes                  | Young; could complement the signed PCR 11 policy rather than replace it                                |
| Remote attestation (Keylime) or network-bound unseal (Clevis/Tang) | A verifier or server releases the secret                      | No local PCR policy to maintain                            | Adds a runtime dependency and breaks unattended recovery                                               |
| Other OS (CoreOS, Flatcar, mkosi images)                           | Upstream Secure Boot and UKI tooling                          | Better supported chain                                     | Loses the declarative NixOS model this design relies on                                                |

Gate for keeping lanzaboote, to be proven on the target hardware:

- Unattended unseal works after a rebuild and a reboot.
- Rollback works after a bad generation.
- A firmware update does not break the PCR 7 policy.
- Key rotation works.

Preferred if the gate fails: signed UKIs from an off-host signing step. Pin the
chosen version and keep a recovery runbook for a node that fails to boot.

### Open

1. **Signed PCR 11 policy with lanzaboote ([item A15](assumptions.md)).** The
   unattended-unseal design depends on it. lanzaboote's stub is not a full
   systemd-stub UKI, and its support for signed PCR policies (`.pcrsig`) must be
   proven on the target hardware before anything else is built. Fallback:
   systemd-boot with signed UKIs.
2. **D3 (PKI):** PKI is assumed to stay on the root cluster; confirm.
3. SPIRE node attestor for TPM: a community plugin or `x509pop` with node
   certificates from the transport CA; confirm maintenance status
   ([item A10](assumptions.md)).
4. Verify every item in [Appendix A](assumptions.md) against the chosen
   versions.
5. Patroni/etcd sizing and failure drills on the target hardware.
6. Delivery date of leader-side rewrap (phase 2, [5.3](identity-perimeter.md));
   edge learners wait for it.
7. Who holds the five escrow shares and the PCR-policy signing key; whether the
   team size can satisfy the separation-of-duties rules without exceptions.
8. Capacity test for N concurrent Transit decrypts at the target fleet size
   (phase 1).
9. Root-custody parameters (design 4.1 Option A′): confirm the per-CA split
   thresholds (proposed eight Tier 0 custodians: root 5-of-8, transport CA
   3-of-8) against the roster and the headcount, and whether the touch-gated
   signing-token import variant (assumption A21, design 12.8) is required or
   RAM-only signing suffices.
10. Operator certificate TTL: the self-signed PIV certificate is valid for one
    year and revocation is removal from the roster at the next deploy (no CRL);
    decide whether a shorter validity with a yearly roster refresh is wanted
    (design 12.9).
11. Whether the OpenBao listener/Raft server key becomes TPM-generated like the
    client key (design 4.3), or stays a delivered file.
12. Optional audit push: the object store and credential model for the
    per-ceremony log sinks (design 12.3).
