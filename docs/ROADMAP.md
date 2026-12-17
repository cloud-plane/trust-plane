# Roadmap and known gaps

- Signed PCR 11 policy (PolicyAuthorize via systemd-measure) instead of
  plain PCR 7 policy; PCR 0/2 deliberately unused.
- Replace the shell unseal helper with a Rust helper that mlocks and
  zeroizes the secret.
- Operator/M-of-N manual unseal: a declarative `trust-operator-unseal` helper
  (mlock/zeroize, stdin-only) and transport choices under no-SSH-forwarding
  (VPN-direct vs bastion relay); see the operator-unseal runbook and design 11.
- Restrict OpenBao 8200 / `sys/unseal` (unauthenticated while sealed) to
  per-source nftables: split `bastionSources` (SSH) from a new `apiSources`
  (Raft peers plus VPN operator pools), and add a second operator-only
  listener requiring an admin-CA client certificate (design 12.9, A24); Tier 1
  `openFirewall = true` is a placeholder.
- `trust-ops` Rust workspace (design 12), landed so far: core (roster
  validation, audit chain, Shamir, secrets, armor) and the online CLI
  (`roster validate`, `audit verify`, `ceremony init`, `unseal submit`,
  `node seal-status`) over VPN-direct mTLS with a software identity; still to
  build: offline `trust-ops-tier0` and online
  `trust-ops` binaries over a shared core, per-ceremony audit log with
  pluggable sinks, card-share custody for the root, transport and admin CAs,
  operator enrolment and node certificate flow.
- Forward audit logs off-host; session recording on bastions.
- VM tests for `spire-db` (Patroni/etcd failover), `spire` (vault
  UpstreamAuthority).
- Lock PCR is 14 (non-resettable; systemd uses 15, 23 is resettable). Verify on the real image that nothing extends 14 before unseal.
- Modules `spire-db`, `spire` evaluate but are untested.

## Test status (TCG, no KVM)

- `tpm-seal`: passes (9 subtests).
- `admin-access`: passes (10 subtests).
- `bao-cluster`: passes (12 subtests: init, EK-bound key delivery, TPM unseal
  without a human, three-voter Raft ring, lock PCR, two audit devices with a
  failing sink, root-token revocation + unauthenticated generate-root, cold
  start, voter-loss failover with ring healing, tampered boot state staying
  sealed, clean boot).
- `bao-operator-listener`: passes (host-side, no VM — second listener with
  admin-CA client certificates enforced while sealed; init and unseal work
  through it; no-cert and wrong-CA clients refused).
- `trust-ops-e2e`: passes (host-side, no VM — the `trust-ops` CLI against a
  real OpenBao: mTLS operator listener, wrapped init, encrypted artifacts,
  stdin unseal, audit chain). Software client identity; the PIV-card signer is
  not built.
- `bao-pgp-key-types`: passes (host-side, no VM — wrapped init to RSA-4096,
  Curve25519 and NIST P-384 recipients).
- `bao-init-pgp`: passes (fast host-side script check, no VM — wrapped init
  with test PGP keys standing in for roster operator keys, encrypted-artifact
  write-out, 3×3 binding matrix, root-token round trip, threshold unseal).
