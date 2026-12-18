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
  validation of the split Tier 0 custody document and Tier 1 manifest, the
  disjointness export, audit chain, Shamir, secrets, armor), the online CLI
  (`roster validate|export-operators`, `audit verify`, `ceremony init`,
  `unseal submit`, `node seal-status`) over VPN-direct mTLS with a software
  identity, and the offline `trust-ops-tier0` skeleton (`roster validate` with
  the pinned manifest, Tier 1 exports and audit header; `env check`; degraded
  mode, refused for prod); still to build: `ca init` and `ca sign` over a
  software card, the PC/SC card crate and `card write|read|attest`, the
  ceremony ISO hash check, pluggable audit sinks, operator enrolment and the
  node certificate flow.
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
- `trust-ops-tier0-offline`: passes (host-side, no VM — no network crate in the
  offline binary's dependency closure). The binary's behaviour (pinned Tier 0
  validation with an audited header, refusals without the pin, exports or audit
  options, prod refusing `--degraded`, overlap and unknown-holder failures) and
  the Tier 1 export are covered by Rust functional tests that run in the
  `trust-ops` and `trust-ops-tier0` package builds.
- `bao-pgp-key-types`: passes (host-side, no VM — wrapped init to RSA-4096,
  Curve25519 and NIST P-384 recipients).
- `bao-init-pgp`: passes (fast host-side script check, no VM — wrapped init
  with test PGP keys standing in for roster operator keys, encrypted-artifact
  write-out, 3×3 binding matrix, root-token round trip, threshold unseal).
