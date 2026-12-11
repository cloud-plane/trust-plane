---
title: "Development: Operator Unseal (M-of-N Manual Recovery)"
linkTitle: "Operator unseal"
weight: 8
---

How the manual, operator-driven unseal path behaves under the node-hardening
baseline, and what it costs. The security rationale for the unseal models
overall (the trilemma and the four options) is design 11; this page is the
operational companion. Manual unseal is **not** the default: routine reboots
unseal unattended from the TPM (design 4.3), as covered in
[TPM tools](../tpm-tools/). Under a recorded decision (design 10) a site may
adopt it as its **primary** model; that mode is covered in
[Manual unseal as the primary model](#manual-unseal-as-the-primary-model).

## When manual unseal applies

TPM auto-unseal (design 4.3) releases U from each node's own TPM at boot and
extends the PCR 14 lock; no human is involved. Manual / M-of-N operator unseal
is for:

- the TPM path is unavailable - a corrupt or missing sealed blob, or a tampered
  boot state that will not clear (design 4.3, design 8.1);
- disaster recovery - all Tier 1 TPMs or hosts lost, U rebuilt from the 3-of-5
  escrow (design 4.5);
- a deliberate human-approval gate - making a compromised node unable to unseal
  without M people. The cost is losing unattended reboot (see design 11).

**Unseal is per-node.** Each node unseals individually. A node rejoining an
already-unsealed cluster does _not_ become unsealed by rejoining: it starts
sealed and must be unsealed itself. A three-node recovery therefore needs the
procedure once per node.

## Lock and reboot semantics

- After a successful unseal the node extends **PCR 14** (the lock); the TPM then
  refuses to release U again until the next reboot (design 4.3).
- **Restarting `openbao.service` re-seals the node and the lock blocks
  re-unsealing. Recover by rebooting the node, not by restarting the service**
  (design 4.3). Operators are deliberately not given a restart command (design
  7.3).
- Reboots are rare in normal life: NixOS applies most changes live, and a reboot
  is needed for kernel or initrd changes and for power or hardware events. The
  manual path is an exception, not the cadence.

## sys/unseal exposure (a security requirement)

`sys/unseal` is **unauthenticated** while sealed: it bypasses the auth mounts
and cannot be disabled, because a sealed node must still accept unseal keys. The
real gates are network reachability, share secrecy, the M-of-N threshold and the
operator's token. Therefore:

- Do **not** expose 8200 or `sys/unseal` outside the management and admin
  perimeter. Restrict 8200 per source: Raft peers only between the three nodes;
  operator unseal only from bastion or VPN admin sources. `openFirewall = true`
  in the Tier 1 profile is a placeholder to tighten (design 4.2).
- Optionally require mTLS client certificates on the API listener so that even
  an allowed source needs a valid cert. Verify OpenBao support before relying on
  it (an assumptions item like A1 or A2).
- Rate-limit and alert unseal attempts and seal-status changes (design 7.7).
  OpenBao cannot audit `sys/unseal` while sealed, so attribution comes from
  host, bastion and VPN logs plus helper logging.

## Protecting the operator's share

Each operator's unseal key (share) is protected at rest and gated at use:

- **Split.** The seal is M-of-N (Shamir), so no single share reveals U. The
  current root seal is 1/1 with a 3-of-5 _escrow_; running operator unseal means
  rekeying the seal to M-of-N so each operator submits one share and OpenBao
  combines server-side (design 4.2, design 8.3). A 1/1 seal would force
  client-side reconstruction of U on one machine, a single point.
- **At rest.** The share is ciphertext whose decryption key is bound to the
  operator's **YubiKey** (`age-plugin-yubikey` FIDO2, or the OpenPGP card
  applet): non-exportable, requiring touch and PIN. A laptop TPM can seal it
  instead (PCR-bound), but that ties the share to one managed machine, so the
  YubiKey is the better per-operator anchor.
- **Stacking.** Shamir M-of-N plus per-operator tokens means an attacker needs M
  shares _and_ M physical tokens (touch and PIN) _and_ a network position.
- **The laptop is the exposure point.** The plaintext share exists in the
  operator's RAM during decryption and submission. Hardware protects the share
  at rest, not the decrypted plaintext in use.

The same YubiKey does SSH login (FIDO2 `ed25519-sk`, touch and verify, design
7.3), share decryption, and optionally the mTLS client identity.

## Hardening constraints and transport options

The node baseline (design 7.3; module `admin-access`) is: SSH bastion-only
(`bastionSources`), `AllowTcpForwarding = false`, `AllowAgentForwarding = false`
(admins via a `Match` block), named accounts, no standing root, auditd and sudo
allowlists. Reconstruction happens on the operator's laptop, not an air-gapped
box, and the operators are geographically separated.

`AllowTcpForwarding = false` blocks **both** `ssh -L` and ProxyJump (`ssh -J`),
because ProxyJump opens a `direct-tcpip` channel on the bastion. So the share
can be neither tunnelled to 8200 nor jumped to the node's SSH. What remains:

| Path                            | How                                                                                                                                          | Bastion sees plaintext?  | Notes                                                                |
| ------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------ | -------------------------------------------------------------------- |
| **VPN-direct** (if routable)    | The laptop curls `https://<node>:8200/v1/sys/unseal` over the VPN                                                                            | no (not in path)         | cleanest; needs a VPN route and firewall allow                       |
| **SSH-exec + remote submitter** | `age -d -i <yb> share.age` piped to `ssh bastion` running a submitter that POSTs to 8200                                                     | **yes**                  | exec and stdin, not forwarding; simple                               |
| **SSH-exec + TLS-over-stdio**   | The bastion runs `nc <node> 8200` as a blind byte shuttle; the laptop runs the TLS client over the channel stdio (end-to-end laptop-to-node) | **no** (ciphertext only) | keeps the bastion blind; confirm relaying is regulatorily acceptable |

In every case the submission tool and the CA certificate must be in the closure
(immutable NixOS: do not assume `curl` or `nc` exist), and the firewall must
allow bastion to `<node>:8200`. There is no swap, so a plaintext share is never
paged to disk.

## Procedure (each of M operators)

1. Bring up the VPN; SSH to the bastion with the YubiKey (touch and verify).
2. On the laptop, decrypt the share into a pipe held in an mlocked buffer:
   `age -d -i <yubikey-identity> share.age` (touch and PIN).
3. Submit over the chosen transport, piping the share via **stdin only** (never
   argv or shell history), following the discipline of design 4.3.
4. OpenBao accumulates distinct shares; after M it reconstructs U and unseals
   server-side. Duplicate shares do not advance progress.
5. Verify `sys/seal-status` reports `sealed:false`; confirm the Raft leader.
6. The helper zeroizes its buffers and writes an audit line (operator, target,
   timestamp, result - never the share).

## Helper tool

A declarative `trust-operator-unseal` (a `pkgs/` derivation beside
`trust-tpm-tools`) is the right shape: the operator-facing counterpart to the
Rust helper the roadmap already wants for the TPM path (mlock and zeroize). It
should:

- read the share from the YubiKey or age pipeline into an mlocked buffer and
  zeroize it on drop;
- support the three transports above (direct TLS, bastion-exec, TLS-over-stdio);
- shell out to the system `ssh` for FIDO2 auth (robust) rather than assume an
  SSH library's security-key support;
- parse the unseal progress response, retry, and poll seal-status;
- log operator, target and result, never the key.

## Manual unseal as the primary model

A site may run option D (design 11.5) as its primary
operating mode instead of recovery-only, under the recorded decision
(design 10): `trust.tpmUnseal.enable = false` removes
the TPM path entirely (no sealed blob, no `openbao-unseal.service`, no
PCR-14 lock) and OpenBao boots sealed like any other D node. What changes
relative to the recovery-only reading of this page:

- Unseal becomes routine, not exceptional: every boot, every planned reboot
  and every `openbao.service` restart ends sealed until M-of-N operators have
  unsealed that node.
- There is no PCR-14 lock: a re-sealed node is unsealed again **in place**.
  The "recover by rebooting, not restarting" rule above is specific to the TPM
  model, where the lock blocks the unseal helper until the next boot.
- Reboots must be planned: anything that reboots nodes (kernel updates, power
  events, automated rollouts) needs operators present per node, or the
  rollout halts sealed at that node. Automation that can reboot must gate the
  reboot behind an explicit operator action (downstream fleets do this with a
  manual reboot mode in their rollouts).
- The share roster is site data: M-of-N custodians per root of trust, rotated
  by procedure; shares never live in git or on the node.
- The [sys/unseal exposure](#sysunseal-exposure-a-security-requirement)
  requirements are **standing** in this mode, not exception-time: 8200 stays
  inside the management/admin perimeter with per-source rules, and unseal
  attempts and seal-status changes stay rate-limited and alerted. The local
  unix listener on the node is the exposure-free fallback: an operator with
  console or bastion access unseals through it without any network allowance.
- Attribution is continuous here, not per-incident: OpenBao cannot audit
  `sys/unseal` while sealed (the audit devices start after unseal), so host,
  bastion and VPN logs plus the helper's logging are the record of every
  unseal event.

The VM test `trust-manual-unseal` pins this contract: sealed boot with no TPM
path, threshold behaviour, re-seal/re-unseal in place without a reboot, and an
unseal through the local unix listener.

## See also

- Design 11 - unseal security models (the trilemma and the four options).
- Design 10 - the recorded decision making option D a supported opt-in mode.
- Design 4.3 and 4.5 - TPM policy, the lock PCR, the day-0 ceremony and escrow.
- Design 7.3, 7.6, 7.7 - identities, ceremonies, logging and alerts.
- [TPM tools](../tpm-tools/) and [Testing](../testing/) - the automatic path and
  how it is proven.
