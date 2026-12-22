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
- `lib.mkInventory` (design 12.5) derives the Tier 1 roster from the fleet: the
  nodes, addresses, API and operator-listener URLs come from the evaluated
  configurations and each operator's `ssh_pub` from `trust.adminAccess`, so
  they are declared once. It returns the roster as an attrset (for
  `mkOperatorTrust`) and as a JSON file; pinned by `inventory`, which also runs
  `trust-ops roster validate` on it. `write-roster` renders it into the site
  directory and `check` fails when the checked-in roster drifts.
- Operator card identity (design 12.9): `trust-ops --card-serial` signs the mTLS
  handshake with the PIV 9a P-384 key (PIN each time, touch, per signature),
  tested over the in-memory card, and on a YubiKey 5C Nano (5.8.0): the card's
  signature verifies against the key in its certificate, and `node seal-status`
  completed a TLS 1.3 handshake with a local OpenBao operator listener that pins
  only that certificate (PIN, one touch, the roster named the card as its
  operator). Not yet run: a VM test with a card (the sandbox has none), so this
  stays a manual check.
- `trust-ops` Rust workspace (design 12), landed so far: core (roster
  validation of the split Tier 0 custody document and Tier 1 manifest, the
  disjointness export, audit chain, Shamir, secrets, armor), the online CLI
  (`roster validate|export-operators`, `audit verify`, `ceremony init`,
  `unseal submit`, `node seal-status`) over VPN-direct mTLS with a software
  identity, and the offline `trust-ops-tier0` skeleton (`roster validate` with
  the pinned manifest, Tier 1 exports and audit header; `env check`; degraded
  mode, refused for prod; `ca init` and `ca sign` over a software card: AWS-LC
  key, shares wrapped by `gpg`, root self-signed, transport and admin CSRs,
  public record in a committed ceremony directory (`ca/`, `issued/`, `audit/`; `verify` checks the tree with no card), quorum reconstruction with generation and key checks,
  certificates built from a ticket and a profile, audited), the PC/SC card crate
  (`trust-ops-card`: PIV objects and the management-key handshake, tested
  against an in-memory card and on a real YubiKey), decryption on the card
  through `gpg` and `scdaemon`, and `card write|read|attest|list|clear`; hardware spikes A17-A20 and A23 are
  verified on a YubiKey 5 (firmware 5.8.0); still to build: the PIV signer for the
  operator identity, the ceremony ISO hash check, pluggable audit sinks, operator enrolment and the
  node certificate flow.
- Forward audit logs off-host; session recording on bastions.
- `spire-db`: peers are admitted by the one IPv4 address in `nodes`, so a
  node name with a second address (AAAA) stalls each connection to it. The
  `spire` database and role are still a manual day-0 step (`lab/trust-lab
  configure` scripts it for the dev lab only).
- OpenBao configuration: declared with `lib.mkBaoConfig`, applied and checked
  by `trust-ops bao`; certificate logins and root token revocation
  (`bao retire-root`, design 4.5 step 8) are tested by `trust-ops-e2e` with
  software keys, the card login is not. Nothing runs `verify` on a schedule or
  alerts on writes (design 7.5); the writer login `ci` is root in effect and who
  holds it is not decided; there are no `bao-admin-*` roles, `pki-operators`,
  Transit keys or quotas; making a new root token is a manual `curl` procedure;
  the SPIRE database has no tooling.
- `trust-ops cluster status` reads OpenBao only, on demand (tested by
  `trust-ops-e2e` on one node); hosts, etcd, Patroni and SPIRE are checked by
  the dev lab alone, and nothing runs either on a schedule.
- Nodes are to pull and apply their own configuration; only the push by
  `colmena` exists.
- Node certificates (`trust.nodeCerts`): a failed renewal is a failed unit; nothing alerts on it. The node client key that
  can request new ones is a PEM file (on the encrypted root), not TPM resident.
- The Tier 1 profile's two audit devices are both files on the same node
  (design 7.7); shipping one off the host is left to the site.
- The `pki-operators` intermediate has no signing profile.
- Transport certificates (`trust.nodeTls`): the keys are plain files (open item
  11 in design 10), nothing warns before the yearly expiry, a key cannot be
  rotated without removing it by hand, and a renewal needs an OpenBao restart.
- Encrypted root (`trust.diskEncryption`): bound to PCR 7 (and an empty PCR 15)
  only until the signed PCR 11 policy exists, so any image signed with the same
  Secure Boot key that does not measure the volume key into PCR 15 opens it. No
  automated test combines the encrypted root with the lanzaboote chain; the dev
  lab (`lab/trust-lab`) runs it by hand. Not tried on real hardware.
- Node replacement: no revocation, so a lost node's transport client
  certificate keeps logging in as that node until it expires. Replacing the
  `bootstrapNode` means changing it in the site by hand
  ([Node operations](development/node-operations.md)).
- Secure Boot key rotation is a manual procedure in which the boot files must be
  signed by hand before the reboot, or the node does not boot. No VM test covers
  it; `lab/trust-lab rotate-sb` rehearses it.
- SPIRE: `trust.spire` chooses no node attestor (the VM test uses a join token;
  design assumption A10 is open) and the Tier 1 profile runs no agent. The
  server reads its certificates as systemd credentials, so a renewal restarts
  it. Renewal of the OpenBao client certificate (yearly, design 4.4) is manual.
- Lock PCR is 14 (non-resettable; systemd uses 15, 23 is resettable). Verify on the real image that nothing extends 14 before unseal.

## Test status (TCG, no KVM)

- `tpm-seal`: passes (9 subtests).
- `openpgp-vpcd`: passes (8 subtests; a spike: share storage in OpenPGP data
  object `0102` and decryption on a virtual card). Not in CI. Open from it:
  `decrypt_on_card` stops only `gpg-agent`, so a following call can find the
  reader still held by the exiting `scdaemon`.
- `piv-vpcd`: passes (6 subtests; a spike: share objects in PIV certificate
  objects and decryption on the same virtual card). Not in CI. Open from it, for
  cards other than YubiKeys: `trust-ops-card` must select PIV by the nine byte
  application id; `5fc1xx` object ids are refused; the PIV serial (decimal) is
  compared with the one `gpg` reports (hex on Nitrokey).
- `admin-access`: passes (10 subtests).
- `bao-cluster`: passes (12 subtests: init, EK-bound key delivery, TPM unseal
  without a human, three-voter Raft ring, lock PCR, two audit devices with a
  failing sink, root-token revocation + unauthenticated generate-root, cold
  start, voter-loss failover with ring healing, tampered boot state staying
  sealed, clean boot).
- `secure-boot`: passes (KVM; 5 subtests: Secure Boot on with the lock PCR
  untouched, unattended unseal bound to PCR 7, refusal with Secure Boot off,
  unseal again once restored, modified kernel not booted). QEMU firmware only;
  assumption A14 still needs the real image.
- `spire`: passes (KVM; 7 subtests: `pki-spire` with certificate auth, server
  CA from OpenBao over a PostgreSQL datastore, workload SVID, chain to the
  offline root, restart on the stored CA without an OpenBao login, refusal of
  an unaccepted certificate and recovery).
- `spire-db`: passes (KVM; 11 subtests: certificates issued by `pki-infra` with
  TPM-sealed keys, etcd over mutual TLS, Patroni leader with synchronous
  standby, certificate-only database access, three SPIRE servers on one
  datastore, leader crash with entries kept and writes resuming, old leader
  rejoining, renewal without restarting etcd or PostgreSQL, all nodes rebooting
  with OpenBao down, renewal resuming).
- `disk-encryption`: passes (KVM; 9 subtests: encrypted install, passphrase on
  first boot, enrolment refused without Secure Boot when required, unattended
  boot, nothing readable on the raw disk, no unseal from the running system,
  refusal in another boot state, re-enrolment, refusal after a substituted
  root).
- `node-tls`: passes (KVM; 6 subtests: keys made on the node, no certificate
  before the trust anchor, refusal of another CA, name or key, no silent change
  of the anchor, installation, key permissions).
- `bao-operator-listener`: passes (host-side, no VM — second listener with
  client certificates from a CA pool and from pinned self-signed leaves
  (A27) enforced while sealed, cert auth with a pinned leaf; init and unseal work
  through it; no-cert and wrong-CA clients refused).
- `openbao-operator-option`: passes (evaluation only — the operator listener is
  off by default, rendered as specified when enabled, asserted without a pool).
- `bao-config`: passes (evaluation and one build — the identities of
  `lib.mkBaoConfig`, and refusal of a CA certificate).
- `trust-ops-e2e`: passes (host-side, no VM — the `trust-ops` CLI against a
  real OpenBao, in the baseline (no client certificate) and with the mTLS
  operator listener (the optional hardening, pinned certificate); wrapped init, encrypted artifacts,
  stdin unseal, audit chain, certificate logins, root token retirement and a
  new one by quorum). Software client identity; the PIV-card signer is
  not built.
- `trust-ops-tier0-offline`: passes (host-side, no VM — no network crate in the
  offline binary's dependency closure). The binary's behaviour (pinned Tier 0
  validation with an audited header, refusals without the pin, exports or audit
  options, overlap and unknown-holder failures) and the Tier 1 export are
  covered by Rust functional tests. The shipped `trust-ops-tier0` build has no
  `--degraded` and no `--cards` option, and its package build tests that; the
  tests that need those options run in the dev build of `trust-ops-tier0-ca`.
- `trust-ops-tier0-ca`: passes (host-side, no VM — `ca init` and `ca sign` over
  software cards (the dev build), read by `openssl` (the chain root → transport CA
  → node certificate verifies, the profiles' extensions are present, a SHA-256
  request from `openssl req` is accepted, a ticket signs once; an occupied card
  object, a wrongly named CA certificate and an unwritable output directory are
  refused; holders can present their cards one at a time; a share's PIV object is derived
  from its CA and carries a tag line, and foreign data is replaced only with its
  own flag) and `gpg` (one
  recipient per share, decrypts to the share header)). The functional tests
  (`crates/tier0/tests/ca_init.rs`, `ca_sign.rs`: shares reconstruct the
  certificate's key, a stale card, a tampered object, a wrong PIN, too few
  cards, a forged record, ticket and request mismatches, an overlap and a card
  weaker than the manifest's card policy (touch, PIN tries) each refused with
  nothing written, the audit log carrying no share) run in this check's dev
  build. So do those of the OpenBao intermediates (`tests/intermediates.rs`:
  the root signs `pki-infra` and `pki-spire` with name constraints from the
  manifest, and `openssl verify` rejects leaves outside them).
- `bao-pgp-key-types`: passes (host-side, no VM — wrapped init to RSA-4096,
  Curve25519 and NIST P-384 recipients).
- `bao-init-pgp`: passes (fast host-side script check, no VM — wrapped init
  with test PGP keys standing in for roster operator keys, encrypted-artifact
  write-out, 3×3 binding matrix, root-token round trip, threshold unseal).
