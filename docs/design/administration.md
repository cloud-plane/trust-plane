---
title: "Root of Trust: Administration, Access and Audit"
linkTitle: "Administration"
weight: 7
---

Part of the [Root of Trust](../index.md) design. Section numbers are global
across the parts of this design.

## 7. Administration, access and audit

### 7.1 Principles

1. **Named accounts only**: individual identity in every system; no shared
   accounts, tokens or keys.
2. **No standing privilege**: day-to-day access observes and runs approved
   runbooks; changes go through reviewed code; elevation is time-boxed and
   logged.
3. **Two-person control** for anything that can change trust: policy, PKI,
   Transit key lifecycle, audit configuration, auth methods, seal key material,
   the PCR-policy signing key, admin-domain role assignments.
4. **Logs leave the box and the admin domain.**
5. **Admin access must not depend on what it administers**, nor on IAM, except
   for cloud admins who use the Keystone API itself. Break-glass works with
   every other service down.
6. **Separation of duties** between operating, approving, auditing and custody.

### 7.2 Roles

| Role                         | Can                                                                                                                                          | Cannot                                                                   |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| **Custodian** (Tier 0)       | Hold one share; attend ceremonies                                                                                                            | Any Tier 1 access by virtue of the role                                  |
| **Ceremony officer**         | Run the signed tooling                                                                                                                       | Act without quorum and a witness                                         |
| **Security officer**         | Approve policy, PKI, Transit, audit and role-model changes; hold the PCR-policy signing approval; review audit; approve emergency operations | Deploy, SSH to hosts, hold shares or operator/admin roles                |
| **Auditor**                  | Read-only on the external log store and audit configuration                                                                                  | Any write                                                                |
| **Trust-plane admin**        | Author NixOS/OpenBao/SPIRE changes in git, applied after approval; incident response                                                         | Approve own changes; change audit config; read secrets or key material   |
| **Trust-plane operator**     | Observability, approved runbooks (restart service, drain node), bastion SSH                                                                  | Writes to policy/PKI/Transit; sudo outside the allowlist                 |
| **Trust-plane deployer**     | Push merged `main` with colmena; confirm, roll back or unlock a deployment on a node (root)                                                  | Approve the change being deployed; be security officer or auditor        |
| **Site repository approver** | Approve pull requests; administrators also set branch protection (both count as root)                                                        | Approve own changes                                                      |
| **Identity operator**        | `storage-operator` management RPCs within rate limits; observability; runbooks                                                               | Read DEK/KEK/signing keys; approve own emergency rotation; change policy |
| **Identity admin (deploy)**  | Author configuration, images and OPA policy; apply by merge after approval                                                                   | Approve own changes; touch the log pipeline                              |
| **Cloud admin**              | Keystone administration under OPA policy                                                                                                     | Operate hosts; read key material; change OPA policy                      |
| **Legacy DBA**               | Named DBA on the keystone SQL database; break-glass superuser                                                                                | Access to the SPIRE database or any trust-plane system                   |
| **KMS operator / deployer**  | Same split as identity operator/admin for the KMS OpenBao and KMS service                                                                    | Root OpenBao admin; tenant key material                                  |

**Separation of duties:** no one approves their own change; a person holds at
most one of {trust-plane admin, identity admin, KMS deployer, security officer};
trust-plane admins hold no identity or KMS operator/admin roles. A trust-plane
deployer may also be a trust-plane admin or operator. **Fewer than
the escrow threshold** of custodians (at most 2 of 5) may also hold a
trust-plane admin or security-officer role, so Tier 1 insiders cannot rebuild U
among themselves. If team size cannot satisfy a rule, record the exception and
its compensating control (extra review, logging alert) in the change system.

### 7.3 Identities and authentication

- **Hosts:** SSH only from the bastion network, only for named accounts with
  hardware-backed keys (FIDO2 `ed25519-sk`, touch and verify), declared in the
  NixOS configuration (so access changes are reviewed commits). SSH does not
  depend on OpenBao. Root login and passwords disabled.
- **OpenBao:** per-person **cert auth** with a client certificate self-signed on
  the card (1 year) and pinned in the roster, key generated in PIV slot 9a
  (touch and PIN `ALWAYS`, on-card attestation recorded); one entity per person,
  CN is the person id. The same certificate is the mTLS identity on the optional
  operator listener while OpenBao is sealed (design 12.9); an offline admin CA
  that signs these certificates instead is the documented next hardening. OIDC
  against IAM and userpass/TOTP are not used for admin roles. Tokens live <= 1
  hour (max 4), are never persisted (token helper off), and are re-issued by
  fresh certificate login.
- **Policies by role** through groups (`bao-operator-ro`, `bao-admin-transit`,
  `bao-admin-pki`, `bao-admin-auth`, `bao-security-officer`, `bao-auditor`,
  `bao-issue-operator-cert`); nobody holds all; no human policy has `sudo` on
  `sys/` paths that change trust. _Current state:_ identity groups name entity
  ids that exist only after a first login, so `lib.mkBaoConfig` attaches
  policies to the certificate logins, and has `bao-verify`, `bao-operator`,
  `bao-ci` and `bao-emergency` only.
- **Service identities** (CI, per-node OpenBao Agent, SPIRE upstream authority):
  cert auth, narrow policies, short-lived tokens, no human-readable credentials.
- **Joiner/mover/leaver:** access by reviewed commit plus ticket; offboarding
  within 24 hours (remove key and OpenBao alias, revoke certificates, rotate
  anything readable). Each admin has two hardware tokens registered separately.

### 7.4 Root token and break-glass

- **No root token exists after day 0** (ceremony step 8). Tokens are never
  stored, put in CI or used for routine work.
- **Quorum path:** `generate-root` requires U. The intended path is **3 of 5
  custodians** in a Tier 0 ceremony. U can also be obtained from any node's TPM
  by someone who controls the PCR-policy signing key ([4.2](tier1/openbao.md)),
  which is why that key has the same custody as the escrow. The root token is
  used for one approved task, short TTL, revoked immediately, alerted and
  reviewed within 24 hours.
- **Sealed emergency identity:** a pre-issued admin certificate and key on a
  hardware token in a dual-control safe, bound to a full-admin role. Retrieval
  needs two people and a ticket; first use pages immediately; afterwards it is
  revoked and replaced in the next light ceremony; review within 24 hours. This
  identity is an **explicit exception to the CI-only write rule (7.5)**: it can
  write directly. Every write made with it must be reconciled into the
  repository by a normal reviewed pull request within 24 hours, and the drift
  job (7.5) stays red until that is done.
- **Host break-glass** (dual-control retrieval of emergency access) also covers
  the IAM quorum-bypass path (7.6).

### 7.5 Two-person control and change flow

- **OpenBao trust-changing writes** (policy, auth method, audit device, PKI
  mount/import, Transit key deletion, `min_decryption_version`) are applied
  **only by the CI service identity** after a pull request with two approvals
  including the security officer; human admin policies are denied write there.
  The only exception is the sealed emergency identity (7.4).
  Vault-Enterprise-style control groups are not assumed in OpenBao
  ([item A6](assumptions.md)). A scheduled job diffs live configuration against
  the repository and alerts on drift. _Current state:_ an operator applies the
  merged repository with the `ci` login; nothing enforces the approvals, and no
  job diffs on a schedule. Who may hold that login is undecided.
- **Deployment:** nodes pull their system configuration and apply it
  themselves; a trust-plane deployer can also push it with colmena. Either way
  it comes from protected `main` of the site repository (signed commits, two
  approvals). With pull, the site's CI builds the closure and signs it for the
  cache, and pushes nothing. A new closure also needs a **signed PCR 11
  policy**: a separate gate performed by the security officer with the signing
  key in an HSM, never on the CI runner. A compromised runner can therefore not
  ship a closure that unseals U. _Current state:_ nodes are deployed by push
  with colmena; pull is designed below and implemented in part.
- **The PCR-policy signing key is equivalent to the escrow quorum**
  ([4.2](tier1/openbao.md)): a signed policy for a malicious closure releases U
  on any node. Signing therefore needs the security officer **and** a second
  approver present (HSM M-of-N authentication or dual-control access), every
  signature is logged to the external store with the closure hash, and its
  backup lives in the escrow set. Suspected compromise triggers revocation of
  the key epoch and a rekey of U ([8.3](resilience.md)).
- **Cross-perimeter requests** (rule [2.2.6](trust-model.md)): new OpenBao
  roles, SPIRE entries or Transit keys for IAM or the KMS are pull requests
  against the trust-plane repository, approved by the trust-plane security
  officer.
- **SPIRE** registration entries are code. The site pulls them from git and
  applies what was merged with two approvals ([14](tier1/spire.md)); CI has no
  access to SPIRE. The admin API is on a local socket; manual entries are
  break-glass and alert. _Current state:_ nothing applies declared entries yet.

#### Pull deployment

Implemented (`trust.pull`, the `pull`, `rollout` and `tier1-cluster` VM
tests): the agent, its
signature and history checks, the confirmation by root, the binary cache, the
rollout gate, the revision reports and the staleness alert. An alert is a
journal entry of priority `err`; delivering it to a person is the log
pipeline's work (7.7), which this repository does not have yet.

**Agent.** Each node runs [`comin`](https://github.com/nlewo/comin), which
polls the site repository, evaluates the node's own `nixosConfigurations`
entry, builds it and switches to it. nixpkgs does not package it, so it is a
pinned flake input of this repository.

**Site repository, not this one.** A node follows its site repository and
nothing else. This repository is a development repository: it moves without
two approvals and a site does not trust its `main`. The site pins it, with
every other input, in `flake.lock`. Taking a newer revision is a pull request
in the site repository, approved like any other change and built by the site's
own CI. Such a change shows only new hashes, so the reviewers read the
upstream difference between the two pinned revisions.

| Upstream (this repository)                          | Site repository                     |
| --------------------------------------------------- | ----------------------------------- |
| `trust.pull` module: agent settings, rollout gate   | Repository URL, read credential     |
| Testing branches disabled, deploy confirmation on   | Allowed signer keys                 |
| Health check, revision report, staleness alert      | Binary cache URL and public key     |
| VM test                                             | Pinned inputs; CI builds and signs  |

**Who enforces what.** The site's forge enforces the two approvals: branch
protection on `main` merges a pull request only with both, allows no direct or
forced push, and exempts no one, administrators included. The node trusts that
and does not count approvals. It fetches `main` over an authenticated
connection to the forge, verifies the signature on the newest commit against
the keys the site lists (GPG or SSH, any one of them), and refuses a `main`
that no longer contains the last commit it saw. A restart of `comin` shortens
that memory to the last commit it deployed, so that a rewrite dropping only
newer, undeployed commits is then accepted.

Where the forge signs its own merges (on GitHub, merge and squash merges; not
rebase merges, which the site then disables), that key is the one to list.
Such a signature shows that the forge made the commit, not that this
repository approved it: the forge signs commits for every repository it
hosts. The approval guarantee therefore rests on the forge and on the
connection to it. A site that wants it to survive a compromised forge or
mirror lists a key held by a person who signs releases instead.

**Approvers and forge administrators are root on every node.** Two approvers
together decide what every node runs. A forge administrator can lift the
branch protection, commit, and have the forge sign it. The site counts both as
root when it assigns them (7.2), and alerts on every change to the protection
of `main`.

The deployed commit is state under `/var/lib/comin`; a node that loses it
accepts any correctly signed commit, including an old one. Testing branches
stay disabled, because they deploy commits that were never merged.

**Binary cache.** The site's CI builds every node's closure and publishes it
to a signed cache that the trust plane does not itself host. Nodes substitute
from it and do not build (`max-jobs = 0`), so a missing path fails the
deployment instead of compiling on a root-of-trust node. NixOS marks the
system closure and unit files `allowSubstitutes = false`, so this also needs
`always-allow-substitutes = true`. A cache outage delays updates and nothing
else. Evaluation stays on the node, so it needs the pinned inputs (from the
cache, or by egress to their sources). The cache key decides what a store path
contains: whoever holds it can ship other contents under the right path, and
until disks bind to a signed PCR 11 policy ([5](tier1/nodes.md)) such a node
still unseals.

**Rollout gate.** `comin` knows nothing about other nodes: without a gate, one
commit restarts etcd, Patroni and SPIRE on all three at once. The deploy
confirmation is set to manual, and a `trust-rollout` service supplies it:

1. take the rollout lock in etcd;
2. check that the cluster is healthy (etcd members, a Patroni leader with
   streaming replicas, OpenBao unsealed, SPIRE healthy);
3. confirm the pending generation by its identifier, so that a newer one is
   not accepted unseen. `comin confirmation accept` takes no identifier, so
   the service calls `comin`'s gRPC interface;
4. after the switch, repeat the check, then release the lock.

A cluster found unhealthy at step 2 is left alone and the lock is given back,
nothing having changed; the node tries again after half a minute. The checks of step 2 reach every etcd member, Patroni
and every OpenBao from one node; SPIRE answers only locally, so each node
checks its own at step 4, before it gives the lock back.

A switch that changes `trust-rollout` must not restart it
(`restartIfChanged = false`); a service that starts and finds the lock in its
node's name resumes at step 4 if it had confirmed a generation, and otherwise
gives the lock back. A failed switch or check leaves the lock held, which stops
the other nodes, and alerts. `trust-rollout status`, `lock` and `unlock`, run
by root on a node, show, take and clear the lock. A lock taken by hand reads
`manual:<name>`, which no node takes for its own.

**Revisions.** `trust-rollout` publishes to etcd, per node, the newest commit
`comin` has evaluated, that commit's closure and the running closure. `comin`
does not deploy a commit that leaves a node's closure unchanged, so a node has
reached a commit when it has evaluated it and runs its closure, not when it
last deployed it. A node that has not reached the head of `main` within a set
time alerts (not in the first ten minutes after its boot), whatever the reason: forge unreachable, signature refused,
evaluation failed or lock held. A node that is down cannot say so itself, so
each node also alerts on a peer whose report is that old. The reports need only
root on a node and etcd (`trust-rollout revisions`); `trust-rollout forget`
drops the report of a removed node.

The boot grace covers one boot: a node already behind that reboots does not
start a new one, or a node rebooting more often than the set time would never
alert. The Tier 1 profile also names the peers, so that one that has never
reported alerts like one that stopped. Without the gate, a node still judges
and logs its own delay, and publishes to etcd only if endpoints are set.

A file the site pins (a CA) enters the configuration as a store file of its
own, not as a path inside the site's source: such a path changes with every
commit, and with it the closure of every node.

**Failure and recovery.** A switch installs the boot entry before it activates,
so after a failed one the new generation is still the boot default. There is
no automatic rollback. The fix is a revert merged to `main`; a node that
cannot take it is rolled back at its console to the previous generation, which
`comin` leaves in place until a newer commit changes the closure. `comin` does
not retry a failed deployment of the same closure. A trust-plane deployer
clears the held lock, once the nodes have evaluated the fix: a node still
waiting with the broken closure would be confirmed for it.

**Day 0 and break-glass.** A node is installed from the site repository, and
the gate cannot pass until the cluster is initialised and healthy. Until then,
and whenever a degraded cluster must take its own fix, a trust-plane deployer
confirms on one node (`comin confirmation accept`) or pushes.

**Push.** colmena push stays supported, with its `deploy` account, for sites
that do not run pull and for cases pull cannot serve. It passes neither the
forge's approvals nor the gate: whoever holds the deploy key is root, and can
ship what was never merged. So the key is held by deployers only, on hardware,
never by CI, and each use is logged off the node. A deployer pushes merged
`main`, one node at a time, holding the rollout lock so that no node pulls
meanwhile. A node running something other than the closure of `main` raises
the staleness alert, which also exposes an unmerged push.

**Left to people.**

- A switch does not restart OpenBao (the nixpkgs unit sets
  `restartIfChanged = false`), so a new OpenBao or its configuration takes
  effect only at a restart, followed by unseal. Reboots stay manual as well.
- A node deploys the newest commit and skips those in between. A change made in
  steps, such as a datastore CA replacement ([13.5](tier1/federation.md)), is
  merged one step at a time, each after all nodes have reached the previous
  one.
- OpenBao's declared configuration is still applied by push (`bao apply`).

**Rejected.** `system.autoUpgrade` has no signature check and no point at which
to gate. Having CI evaluate and nodes fetch a signed store path makes CI alone
decide what runs, and drops the commit check.

### 7.6 Per-area rules

**Tier 0.** Ceremony, custody and share-card rules:
[Tier 0 ceremonies](tier0/ceremonies.md).

**Trust plane (Tier 1).** Hosts are immutable NixOS, no standing interactive
root. `sudo` is allowlisted by role with I/O logging; sessions are recorded
(`auditd` + `tlog` or equivalent) and shipped off-box. PostgreSQL has named DBA
accounts with cert auth, superuser only through break-glass, `pgaudit` on DDL
and role changes. etcd and Patroni use per-person admin certs (the roster's
pinned operator certificates, or admin-CA certificates under that hardening), no
shared root credentials.

#### Identity perimeter

- _Operations:_ `keystone-manage storage` uses gRPC with mTLS on the internal
  management network and a per-RPC allow-list keyed on client identity. Humans
  use **short-lived operator certificates** (<= 8 hours) from `pki-operators`,
  obtained after authenticating to OpenBao with a policy that can only issue the
  person's own operator certificate; the certificate carries the person id and
  the `storage-operator` tag. The existing limits are the floor: `RotateDek`
  2/hour, `ClearQuarantine` 10/hour per operator, emergency rotation confirmed
  by a second operator within 5 minutes with both identities audited. This
  design adds a ticket reference on each call and a security-officer
  notification for any emergency rotation.
- _Quorum-bypass emergency rotation:_ when quorum is lost, emergency DEK and
  OAuth2 signing-key rotations write only to the node's local emergency store
  (UDS + loopback) and are reconciled later. It needs local root, so it is used
  only through host break-glass, with mandatory reconciliation and review within
  24 hours.
- _Quarantine:_ `ClearQuarantine` is a security event: reason in the ticket,
  security officer notified, cause investigated first.
- _Cloud admins:_ the bootstrap admin is used once to create named
  administrators, then disabled (not a break-glass identity). Admins are
  individual accounts in a dedicated admin domain with WebAuthn, no shared
  account; automation uses application credentials or SPIFFE identities with
  narrow roles. Granting `admin`, changing role mappings or federation rules
  that mint admin is **two-person** through the configuration repository; direct
  human API writes to those objects are denied by OPA policy outside
  break-glass. Delegation decisions are keyed on the authentication chain, never
  on token scope.
- _Policy as code:_ `policy/` and role/mapping configuration have protected
  `main`, signed commits, two approvals, mandatory policy tests, and ship in the
  signed release; no human edits on a running node.
- _k8s pool (if used):_ no human `pods/exec`, `attach`, `portforward`,
  `secrets get/list`, `nodes/proxy` or ephemeral containers in the keystone
  namespace outside break-glass; `cluster-admin` is a separate alarmed group;
  deployments only by GitOps with admission policy requiring digest-pinned,
  release-signed images and denying privileged, `hostPath` and extra
  capabilities (only `IPC_LOCK`); Kubernetes audit at `RequestResponse` for
  secrets, exec, RBAC and admission in the namespace; k8s etcd encryption, if
  used, goes through the root OpenBao Transit as a platform consumer approved by
  the trust plane.
- _Releases:_ built by CI from a tagged commit with `cargo-deny` and `cargo-vet`
  passing, SBOM produced, artifacts and images signed, promotion needs two
  approvals, the deployed digest is audited, rollback uses the prior signed
  release. Key-handling changes also update the IAM crypto inventory.

**KMS perimeter.** Same pattern with its own operator/deployer roles, its own
admin certificates, its own audit stream; destructive key operations are
two-person; no access to root OpenBao administration. KMS OpenBao trust-changing
writes (policy, mounts, audit devices) go through CI with two approvals like the
root's (7.5). The KMS OpenBao's own break-glass root token follows 7.4, with its
recovery material escrowed separately from the root's.

### 7.7 Logging, monitoring and review

#### Sources

- **OpenBao:** at least **two audit devices** (local file on a separate volume
  and a socket/syslog forwarder). OpenBao refuses requests when no audit device
  can log, so a second device keeps the cluster up if one sink fails. Sensitive
  fields remain HMAC-hashed. Audit device changes are trust-changing (7.5).
- **Hosts:** `auditd` (privileged execs, key files), journald remote forwarding,
  SSH/sudo sessions, TPM unseal and PCR-lock logs.
- **Services:** SPIRE server and registration changes, `pgaudit`, Patroni and
  etcd authentication and membership events, CI/deploy logs, ceremony
  transcripts.
- **IAM:** CADF events: authentication, role and mapping changes, admin actions,
  revocations, management RPCs and dual-control events (both identities),
  quarantine, emergency rotation, local-store reconciliation, signing-key
  rotations. Legacy SQL DDL and role audit.
- Streams are separate per perimeter; OpenBao entries for IAM roles (Transit
  calls) live in the trust-plane stream and are correlated by request id.

**Transport and storage:** forwarders write to an **append-only, write-once
store** in a separate admin domain; Tier 1 and Tier 2 admins cannot delete or
alter it, auditors read only; sink outages buffer to disk and alert. Time uses
authenticated sources; a daily hash-chain checkpoint is published to a Tier 0
location. Retention 1 year online, 7 years archived (adjust to compliance).

#### Alerts (page security officer / on-call)

- Trust plane: any `generate-root` or root-policy token use; any emergency
  identity use; any PCR-policy signature (with closure hash); KMS seal-key
  use from an unexpected token or address; seal/unseal events, TPM unseal or
  PCR failures, Raft peer changes; audit device added/removed/failing;
  policy, auth-method or mount changes not made by CI; drift; a change to the
  protection of the site's `main`; a node behind that `main` or a held
  rollout lock; Transit key deletion or config change outside schedule; SPIRE
  entries not declared in git; new SSH login or sudo outside the allowlist;
  PostgreSQL/etcd role changes.
- Identity: emergency rotation, emergency-store write, quarantine or
  `ClearQuarantine`, DEK rotation outside schedule; management RPC from an
  unknown identity, denied operator action or rate-limit hit; new admin-domain
  role assignment, bootstrap-admin login, unusual admin login, mass revocation;
  OPA/mapping change outside CI; deployed digest differing from the signed
  release; k8s exec/RBAC change in the namespace; Raft membership change or
  learner join from an unexpected identity; abnormal Transit decrypt volume;
  attestation-key change.

**Review cadence:** weekly privileged-access review by the security officer;
monthly recertification of all roles, certificates and tokens; quarterly drills
(single-node rebuild, break-glass, quorum-loss emergency rotation and
reconciliation, quarantine recovery, learner join during an OpenBao outage);
yearly full restore from escrow and a full Tier 0 rehearsal including custodian
verification.

### 7.8 Staffing

Headcount follows from the rules in 7.1-7.6. These figures are derived from this
design, not from an external standard; the KMS perimeter is not counted (add 2-3
people if it is operated).

#### Constraints that drive the numbers

- Escrow is 3-of-5, so there are **5 custodians**, of whom **at most 2** may
  also be trust-plane admins or the security officer.
- Trust-plane changes need an author, a peer reviewer and the security officer
  as second approver; the security officer holds no admin or operator role.
- PCR-policy signing needs the security officer plus a second approver who is
  not the closure's author (a second security officer, or a custodian).
- Trust-plane admins hold no identity or KMS roles.
- Emergency DEK rotation needs **two distinct identity operators**.
- Ceremonies need three custodians, a ceremony officer and a witness who is not
  the officer.
- Auditor is independent of approvers.

#### Minimum by area

| Area                 | Hard minimum                                               | Recommended                       | Notes                                                                                                                   |
| -------------------- | ---------------------------------------------------------- | --------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| Tier 0               | 5 custodians (3 per ceremony)                              | 5                                 | Officer and witness come from existing staff. Three custodians must hold no trust-plane admin or security-officer role. |
| Tier 1 (trust plane) | 2 admins/operators                                         | 3                                 | Author plus peer; security officer is the second approver.                                                              |
| Identity perimeter   | 2 (operators, deploy admins, cloud admins and DBA overlap) | 3                                 | Two operators satisfy dual control; a third covers absence.                                                             |
| Shared               | 1 security officer                                         | 2 security officers and 1 auditor | A single security officer blocks all trust changes and PCR signing when absent.                                         |

#### Totals

| Level         | People                                                                                                     | What it means                                                                                                                                                                                |
| ------------- | ---------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Hard minimum  | **6**: 1 security officer, 2 trust-plane admins, 2 identity admins, 1 further custodian (e.g. the auditor) | Rules are satisfiable on paper. Custodians: 2 from the security officer and a trust-plane admin, 2 from identity admins, 1 other. Any absence blocks approvals, trust changes or ceremonies. |
| Recommended   | **9**: 2 security officers, 3 trust-plane admins, 3 identity admins, 1 auditor                             | Tolerates one absence per role. Response is business-hours with best-effort paging.                                                                                                          |
| 24/7 rotation | **about 12-14**: 4+ trust-plane, 5+ identity, 2 security officers, 1-2 auditors                            | Sustainable 1-in-4 to 1-in-5 pager rotation per perimeter.                                                                                                                                   |

#### If the team is smaller than the target

- Reduce the escrow to 2-of-3 custodians or use an HSM with quorum cards. This
  lowers custodian headcount but weakens the quorum guarantee.
- Borrow the security officer or auditor from another team or organisation, as
  long as they stay independent of operators and deployers.
- Have another team run ceremonies as officer and witness.
- Record every exception in the change system with a compensating control (extra
  review, additional alerting) and revisit it at the annual access-model review.
  Never merge approver and author roles for trust-changing changes.
