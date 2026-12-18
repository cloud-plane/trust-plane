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
  (Raft peers plus VPN operator pools; Tier 1 `openFirewall = true` is a
  placeholder). Baseline: `init` and `unseal` use the ordinary listener, with
  `init` race detection. Optional hardening: a module option that adds a second
  operator-only listener trusting pinned operator certificates (design 12.9,
  A24, A27); the admin CA that would sign them instead is the documented next
  hardening, not planned yet.
- Operator listener option (design 12.9): `trust.openbaoRoot.operatorListener`
  landed (off by default; `clientTrustFile` is the pinned-leaf or CA pool) and
  is pinned by `openbao-operator-option`. `lib.mkOperatorTrust` renders the
  roster's pinned certificates into `clientTrustFile` (refusing any certificate
  that does not match its `operator_cert_sha256`), and `lib.mkFleet`
  `operatorTrustFile` turns the listener on fleet-wide; both are pinned by
  `operator-trust`. Still to do: a VM run with the option enabled.
- `trust-ops` Rust workspace (design 12), landed so far: core (roster
  validation, audit chain, Shamir, secrets, armor) and the online CLI
  (`roster validate`, `audit verify`, `ceremony init`, `unseal submit`,
  `node seal-status`) over VPN-direct mTLS with a software identity; still to
  build: offline `trust-ops-tier0` and online
  `trust-ops` binaries over a shared core, per-ceremony audit log with
  pluggable sinks, card-share custody for the root and transport CAs,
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
  client certificates from a CA pool and from pinned self-signed leaves
  (A27) enforced while sealed, cert auth with a pinned leaf; init and unseal work
  through it; no-cert and wrong-CA clients refused).
- `openbao-operator-option`: passes (evaluation only — the operator listener is
  off by default, rendered as specified when enabled, asserted without a pool).
- `trust-ops-e2e`: passes (host-side, no VM — the `trust-ops` CLI against a
  real OpenBao, in the baseline (no client certificate) and with the mTLS
  operator listener (the optional hardening, pinned certificate); wrapped init, encrypted artifacts,
  stdin unseal, audit chain). Software client identity; the PIV-card signer is
  not built.
- `bao-pgp-key-types`: passes (host-side, no VM — wrapped init to RSA-4096,
  Curve25519 and NIST P-384 recipients).
- `bao-init-pgp`: passes (fast host-side script check, no VM — wrapped init
  with test PGP keys standing in for roster operator keys, encrypted-artifact
  write-out, 3×3 binding matrix, root-token round trip, threshold unseal).
