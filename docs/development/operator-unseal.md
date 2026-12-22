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
  perimeter. Restrict the API per source with a dedicated `apiSources` set
  (Raft peers between the three nodes, plus the VPN operator pools), separate
  from `bastionSources`, which gates SSH on 22 only. `openFirewall = true`
  in the Tier 1 profile is a placeholder to tighten (design 4.2).
- The baseline sends `unseal` to the ordinary listener with no client
  certificate: the share is the credential, so an exposed `sys/unseal` leaks
  nothing, and the exposure is a nuisance (garbage shares, `reset`) from sources
  already inside `apiSources`. `sys/init` is the sharper edge, because the first
  caller on an uninitialised node picks the recipient keys; a node found
  already initialised during a ceremony is treated as failed and rebuilt
  (design 12.9).
- **Optional hardening:** put operator unseal on a second, operator-only
  listener that requires a pinned operator certificate (the operator's PIV 9a
  certificate from the roster), so that even an allowed source needs a valid
  card; it is enforced in the TLS handshake and so also while sealed (design
  12.9, assumptions A24 and A27). The existing listener stays for nodes, SPIRE
  and CI. A site that wants enrolment without a configuration deploy per
  operator can later add an admin CA (design 12.9).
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
can be neither tunnelled to 8200 nor jumped to the node's SSH, and a custom
relay on the bastions is not assumed. The supported path is therefore
**VPN-direct**: the laptop submits `https://<node>:<operator-port>/v1/sys/unseal`
over the VPN with its mTLS identity, which needs a VPN route and the VPN pool in
`apiSources`. The runbook previously also described an SSH-exec remote submitter
(the bastion sees the plaintext share) and a TLS-over-stdio byte shuttle via
`nc`; neither is provided, because bastions may lack the tools and a relay
binary is unlikely to be accepted. A site without a VPN route may add one as a
site-specific transport behind the helper's `Transport` seam, after confirming
that relaying is regulatorily acceptable.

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

A Raft follower that has just joined reports `sealed` for some seconds after the
threshold share, with its progress back at zero. Poll the seal status before
submitting again.

## Helper tool

A declarative `trust-operator-unseal` (a `pkgs/` derivation beside
`trust-tpm-tools`) is the right shape: the operator-facing counterpart to the
Rust helper the roadmap already wants for the TPM path (mlock and zeroize). It
should:

- read the share from the YubiKey or age pipeline into an mlocked buffer and
  zeroize it on drop;
- support VPN-direct HTTPS with the operator's mTLS identity (other transports
  are a later, site-specific addition);
- shell out to the system `ssh` only for host login (FIDO2 `sk` keys; macOS
  system ssh often lacks them, so the helper detects that and asks for another
  OpenSSH), never for transport;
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
