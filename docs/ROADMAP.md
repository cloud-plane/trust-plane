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
  disjointness exports and checks in both tools, audit chain, Shamir, secrets, armor), the online CLI
  (`roster validate|export-operators`, `audit verify`, `ceremony init`,
  `unseal submit`, `node seal-status`) over VPN-direct mTLS with a software
  identity, and the offline `trust-ops-tier0` skeleton (`roster validate` with
  the pinned manifest, Tier 1 exports and audit header; `env check`; degraded
  mode, refused for prod; `ca init` and `ca sign` over smartcards: AWS-LC
  key, shares wrapped by `gpg`, root self-signed, transport and admin CSRs,
  public record in a committed ceremony directory (`ca/`, `issued/`, `audit/`; `verify` checks the tree with no card, against its audit both ways and against a recorded audit head, which `ca sign` requires; node and operator certificates are path-validated at `ca sign` and in `verify`), quorum reconstruction with generation and key checks,
  certificates built from a ticket and a profile, audited), the PC/SC card crate
  (`trust-ops-card`: PIV objects and the management-key handshake, tested
  against an in-memory card and on a real YubiKey), decryption on the card
  through `gpg` and `scdaemon`, and `card write|read|attest|list|clear`; hardware spikes A17-A20 and A23 are
  verified on a YubiKey 5 (firmware 5.8.0); still to build: the ceremony ISO hash check, pluggable audit sinks, operator enrolment and the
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
- Pull deployment (design 7.5): `trust.pull` has a node follow its site
  repository, proven by the `pull` VM test with a stand-in system closure (SSH
  and HTTPS with a token, SSH- and GPG-signed commits). A
  deployment waits for root (`comin confirmation accept`) or for the rollout
  gate `trust-rollout`, which deploys one node at a time. A node alerts when it
  stays behind `main`; with etcd, nodes also report their revisions and alert
  on a silent or missing peer (the `rollout` VM test; `tier1-cluster` runs the
  Tier 1 health check, the lock and the reports over TLS etcd). An alert is
  only a journal entry of priority `err`, which nothing ships or pages yet. The
  dev lab can serve a forge and a cache (`lab/trust-lab pull`): the three
  lab nodes followed it through one rollout of real NixOS closures, one node at
  a time. A switch fails, and the gate keeps its lock, if a user's last login
  ends just before it: the user manager stops mid-switch and its activation
  errors (seen once in the lab). A real forge (GitHub's token and merge signature) is
  untried.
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
  Secure Boot key that does not measure the volume key into PCR 15 opens it. The
  VM test of the two together (`secure-boot-disk`) does not write the disk with
  `disko`. Not tried on real hardware.
- Node replacement: no revocation, so a lost node's transport client
  certificate keeps logging in as that node until it expires. Replacing the
  `bootstrapNode` means changing it in the site by hand
  ([Node operations](development/node-operations.md)).
- Secure Boot key rotation is run by the operator on each node
  (`trust-secureboot rotate`); nothing coordinates it across the site, and the
  passphrase, TPM and certificate steps after it are by hand.
- Datastore CAs (design 13.5): the Tier 1 profile, `mkBaoConfig` and the lab use
  `pki-etcd` and `pki-db`, self-signed and pinned by the site. The CAs last one
  year. `tier1-cluster` covers the bootstrap and the replacement of both CAs
  under writes; nothing coordinates the steps, and the only warning is a failed
  unit on the node. `lab/trust-lab replace-ca` ran once on the
  three lab VMs; the warning unit has not been seen to fire there.
- Sites (design 13): Tier 0 has a trust domain, a transport CA and a
  `pki-spire` per site, without a URI constraint, and `pki-spire` is imported
  without the root. Federation is proven by a VM test with hand-written
  settings only: `trust.spire` has no setting for it.
- SPIRE workload registration (design 14): `trust.spire.reconciler` follows a
  site repository and writes the declared entries (the `spire-reconcile` VM
  test, with SQLite, the server's own CA and `x509pop` for the agent). On the
  Tier 1 profile a site names one node (`mkFleet`'s `spireReconcilerNode`, the
  `tier1-reconciler` evaluation) that under pull deployment follows the pull
  repository; `tier1-cluster` covers a write that all three servers hold. No
  node runs it by default. The dev lab runs it on one node after `lab/trust-lab
  pull`, over the PostgreSQL datastore of three SPIRE servers, with one agent
  (`x509pop` from a lab CA) and a demo workload: run once by hand, entries
  written and held by all three, a deletion repaired, a refused file alerted
  on, a change applied, and the workload given its SVID and losing it. It is
  not tried against a real forge. Its log stays in the journal; an alert is only an entry of
  priority `err`, which nothing ships or pages yet.
- SPIRE: `trust.spire` chooses no node attestor (the VM test uses a join token;
  design assumption A10 is open) and the Tier 1 profile runs no agent. The
  server reads its certificates as systemd credentials, so a renewal restarts
  it. Renewal of the OpenBao client certificate (yearly, design 4.4) is manual.
- Lock PCR is 14 (non-resettable; systemd uses 15, 23 is resettable). Verify on the real image that nothing extends 14 before unseal.

## Test status (TCG, no KVM)

- `tpm-seal`: passes (9 subtests).
- `virtual-card`: passes (6 `cargo test` tests, no VM; `crates/card` against
  Nitrokey's applets in process).
- `piv-vpcd`: passes (9 subtests: `ca init` and `ca sign` on a virtual card that
  is not a YubiKey, share objects in PIV certificate objects; two decryptions
  back to back, and a killed `ca sign` leaves no `scdaemon`). No real Nitrokey
  has been tried.
- `lab-ceremony`: passes (6 subtests: the shipped `trust-ops-tier0` on the
  lab's offline ceremony machine, 3 of 5, five virtual cards in one reader).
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
  trust bundle ending at `pki-spire`, restart on the stored CA without an OpenBao login, refusal of
  an unaccepted certificate and recovery).
- `spire-reconcile`: passes (KVM; 13 subtests: an agent whose certificate
  arrives late starting by itself, declared entries written and a
  workload SVID through a node entry, manual change and deletion repaired by the
  timer, unsigned and rewritten heads refused, a refused file and a refused
  write, a removed workload losing its SVID, the deletion limit, a foreign entry
  kept until named, an unreachable and a silent git server, a SPIRE server that
  does not answer).
- `spire-db`: passes (KVM; 13 subtests: certificates issued by `pki-etcd` and
  `pki-db`, foreign and root-signed certificates refused, Patroni REST over mutual
  TLS,
  TPM-sealed keys, etcd over mutual TLS, Patroni leader with synchronous
  standby, certificate-only database access, three SPIRE servers on one
  datastore, leader crash with entries kept and writes resuming, old leader
  rejoining, renewal without restarting etcd or PostgreSQL, all nodes rebooting
  with OpenBao down, renewal resuming).
- `tier1-cluster`: passes (KVM; 13 subtests: transport certificates, operator
  unseal, declared configuration applied, datastore CAs and `pki-spire`, no
  datastore before the CAs are pinned, certificates at the first try, etcd and
  Patroni, three SPIRE servers, declared entries written by one node and held
  by all, datastore CA replacement, rollout health check, lock and reports,
  cold start of all nodes).
- `spire-federation`: passes (KVM; 7 subtests: site `pki-spire` under one root,
  bundle ending at the intermediate, first bundle exchange, workload SVIDs with
  the peer's bundle, `spiffe` crate mutual TLS across sites, cross-site forgery
  refused, renewed authority reaching the peer).
- `disk-encryption`: passes (KVM; 9 subtests: encrypted install, passphrase on
  first boot, enrolment refused without Secure Boot when required, unattended
  boot, nothing readable on the raw disk, no unseal from the running system,
  refusal in another boot state, re-enrolment, refusal after a substituted
  root).
- `secure-boot-disk`: passes (KVM; 10 subtests: rotation refused without Secure
  Boot or for a foreign key, install on an encrypted root, key enrolment by `systemd-boot`,
  unattended boot, a failed key change, `trust-secureboot rotate`, re-enrolment
  of the disk, a rotation finished by `resign`, firmware reset taking the new keys).
- `disk-layout`: passes (KVM; 6 subtests: passphrase over SSH,
  `nixos-anywhere` install, partitions, signed boot files, key files for the
  firmware, recovery).
- `node-tls`: passes (KVM; 6 subtests: keys made on the node, no certificate
  before the trust anchor, refusal of another CA, name or key, no silent change
  of the anchor, installation, key permissions).
- `pull`: passes (11 subtests).
- `rollout`: passes (14 subtests).
- `pull-pinned-ca`: passes (evaluation only).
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
  not exercised.
- `trust-ops-tier0-offline`: passes (host-side, no VM — the offline binary's
  dependency closure is exactly the reviewed list, with no network client). The binary's behaviour (pinned Tier 0
  validation with an audited header, refusals without the pin, exports or audit
  options, overlap and unknown-holder failures) and the Tier 1 export are
  covered by Rust functional tests. The shipped `trust-ops-tier0` build has no
  `--degraded` option, and its package build tests that; the tests that need it
  run in the dev build of `trust-ops-tier0-ca`.
- `trust-ops-tier0-ca`: passes (host-side, no VM — the dev build and its
  tests: unit tests of `ca init` and `ca sign` (quorum, reconstruction, fewer
  cards than the quorum) over in-memory cards, and `tests/refusals.rs`, the
  refusals of the built tool that need no card).
- `lab-card`: passes, with an intermittent failure (a VM with the applets behind
  `vpcd` and the real `pcscd`, `gpg` and `scdaemon`: the dev build on its
  hardware path, over one file per person, driven by `lab/card`. `ca init`,
  `ca sign` of node certificates and OpenBao intermediates, `verify`, the card
  commands and the refusals that need cards, the artifacts read by `openssl` and
  `gpg`). Full runs have failed when `pcscd` did not notice a card leave, which
  `lab/card` now retries, and once when `gpg` could not decrypt on a card; the
  causes are not known.
- `card-unseal`: passes (a VM with the applets behind `vpcd`: wrapped init to
  the keys of virtual cards, each share decrypted on its card and submitted to
  a real OpenBao, and again after a restart). No real device.
- `manual-unseal`: passes (one VM — model D with raw shares: sealed boot,
  threshold, re-unseal in place).
- `bao-pgp-key-types`: passes (host-side, no VM — wrapped init to RSA-4096,
  Curve25519 and NIST P-384 recipients).
- `bao-init-pgp`: passes (fast host-side script check, no VM — wrapped init
  with test PGP keys standing in for roster operator keys, encrypted-artifact
  write-out, 3×3 binding matrix, root-token round trip, threshold unseal).
