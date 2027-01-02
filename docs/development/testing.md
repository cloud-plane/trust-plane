---
title: "Development: Testing and Playground"
linkTitle: "Testing"
weight: 4
---

## The VM tests

`tests/default.nix` takes `{ self, lib, pkgs }` and returns one attrset of
`pkgs.testers.runNixOSTest` derivations:

- **`tpm-seal`** (2 swtpm VMs): enrolment idempotence; an EK-bound credential is
  received by the right TPM and **rejected by another TPM**; release works in
  the sealed PCR state (PCR 13 in the VM); tampering PCR 13 blocks release;
  reboot restores it; the lock PCR blocks re-release; reboot clears the lock;
  re-sealing needs `--force`. Proves the whole TPM flow including that the
  plaintext never lands on disk or in the journal.
- **`admin-access`** (3 VMs: target, bastion, intruder): uses the snake-oil keys
  from nixpkgs (`nixos/tests/ssh-keys.nix`); proves bastion-only SSH, no
  root/password login, undeclared users refused, operator sudo allowlist (exact
  commands only), admin sudo via forwarded agent (`pam_ssh_agent_auth`),
  operators cannot forward an agent, `extraAllowedUsers` can log in but have no
  sudo, and that audited execs land in auditd (`ausearch -k exec`).
- **`bao-cluster`** (4 VMs: 3-node cluster + admin workstation, all with swtpm;
  throw-away PKI from `tests/lib/pki.nix`: offline root, name-constrained
  transport CA, per-node certs): init exactly once, EK-bound delivery of the
  unseal key to every TPM, unseal without a human, 3-node raft ring, lock PCR,
  two audit devices (one sink broken), root-token revocation + `generate-root`
  through the unauthenticated endpoints, cold start, voter-loss failover with
  ring healing, a tampered node staying sealed while quorum survives, clean boot
  unsealing again.
- **`secure-boot`** (1 VM with swtpm, booting a signed lanzaboote image through
  UEFI firmware, unseal key bound to PCR 7 as on the hosts): Secure Boot is on
  and nothing has extended the lock PCR; the node unseals after a reboot; with
  Secure Boot off on the same disk and TPM the TPM refuses the key; with it
  restored the node unseals again; a modified kernel is not booted. The boot
  settings are the hosts' own (`modules/measured-boot.nix`). The image layout
  and the throw-away signing keys come from lanzaboote's test modules, which are
  not a public interface, so a lock update may break this check. It does not
  cover real firmware, `sbctl` provisioning, or an old image signed with the
  same key, which PCR 7 alone accepts.
- **`spire`** (1 VM): the `trust.spire` server stores its data in PostgreSQL
  over mutual TLS and gets its signing CA from the OpenBao `pki-spire` mount
  with certificate authentication; an agent joins by token and a workload gets
  an X.509 SVID that chains to `pki-spire`, where the trust bundle ends; with a
  certificate the role does not accept, a restart still serves from the stored
  CA, and without the CA key the server gets none. It does not cover the Patroni
  cluster (`trust.spireDb`) or a production node attestor.
- **`spire-federation`** (2 VMs, each a site with OpenBao, a SPIRE server and
  an agent): each site's `pki-spire` is signed by one offline root and imported
  without it, and is the site's bundle; the servers federate; workloads call
  each other across sites with mutual TLS through the `spiffe` crate
  (`tests/spiffe-probe`, a test-only crate with its own lock file); a
  certificate one site issues under the other's name is refused; a renewed
  `pki-spire` certificate reaches the peer and both sites' workloads. The
  federation settings are written in the test, with SQLite and a join token
  (design 13).
- **`spire-reconcile`** (1 VM): `trust.spire.reconciler` follows a site
  repository over SSH and writes node and workload entries; a workload gets its
  SVID through the node entry and loses it when the entry is removed; the timer
  repairs a manual change; refused heads and files, a refused write, the
  deletion limit, a foreign entry, a git server that is down or silent and a
  stopped SPIRE server; and the agent starting by itself once a certificate
  that was missing is there. SQLite, the server's own CA and an `x509pop` agent
  stand in (design 14).
- **`disk-encryption`** (1 VM with swtpm, booted through systemd-boot): the
  first boot of an encrypted root asks for the passphrase; after
  `trust-disk enroll` it boots unattended and nothing written is readable from
  the raw disk; the running system cannot unseal the disk key; another PCR 7
  value is refused while the passphrase still opens; a substituted root volume
  cannot open the original one; the passphrase typed to `sudo trust-disk enroll`
  is not in the sudo I/O log. Secure Boot is off, so it does not cover the
  lanzaboote chain (`secure-boot-disk` does).
- **`secure-boot-disk`** (1 VM with swtpm): the encrypted root on the hosts'
  boot settings. `systemd-boot` enrols the node's keys into firmware in setup
  mode; after `trust-disk enroll` the node boots unattended under Secure Boot;
  `trust-secureboot rotate`, refused while Secure Boot is off or for a key the
  firmware does not hold, leaves new keys in the firmware, on the boot files and
  in the key files, and the disk asks for the passphrase until it is enrolled
  again; a failed key change leaves the previous keys to restore, and a run that
  stops later is finished by `resign`; firmware reset to setup mode takes the new keys. QEMU firmware only; the disk
  is not written by `disko` (`disk-layout` does that).
- **`disk-layout`** (2 VMs): an operator sends the recovery passphrase over SSH
  and runs `nixos-anywhere` against a machine that runs an installer: partition
  labels and types, LUKS2, signed boot files with keys made on the node, the key
  files and setting `systemd-boot` enrols from, and the documented recovery. The
  node's mounts are checked at evaluation. It does not boot the installed node;
  the lab does.
- **`pull`** (2 VMs: a node with `trust.pull`, and one machine for the forge,
  its CI and the binary cache): the node takes a signed commit over SSH,
  substitutes it from the signed cache and waits for root; refuses an unsigned
  commit, another signer, a rewritten `main` and a testing branch; does not
  build what the cache lacks; alerts, without the gate, when it stays behind.
  A second node follows over HTTPS with a token and takes a GPG-signed merge
  commit, but not one signed by another key. The "system" is a stand-in
  derivation, so no NixOS closure is switched.
- **`rollout`** (3 VMs: two nodes, and the forge with etcd): `trust-rollout`
  deploys on one node at a time; leaves an unhealthy cluster alone; keeps the
  lock after a failed switch or check, which stops the other node; resumes
  after a restart. A kept lock alerts, a hold taken by hand stays, and a commit
  reverted before it was deployed is not confirmed. Each node reports its revisions; a commit with an unchanged
  closure counts as reached; a node running something else, a refused commit and
  an unreachable forge alert, as does a peer of a node that stops reporting or
  has never reported. The health check is a stand-in and etcd has no TLS.
- **`pull-pinned-ca`** (evaluation only): a CA the site pins reaches the rollout
  gate, and a pinned GPG signer key reaches the agent, as store files of their
  own, not as paths in the site's source.
- **`node-tls`** (1 VM): `trust-tls` makes the node's keys and requests; it
  installs a certificate only if it is for that key, names the node and chains
  to the installed root, and does not replace the root unasked. The certificates
  are signed by a test CA, not by `trust-ops-tier0`; the dev lab joins the two.
- **`tier1-cluster`** (4 VMs: three nodes on `nixosModules.tier1` and one
  machine for the operators and Tier 0): from empty nodes to SPIRE with the
  commands of [Tier 1 init](lab/tier1-init.md). Transport certificates through
  `trust-tls`; `ceremony init` and unseal by two operators (model D, as the
  lab); `bao apply`, `generate-ca`, `csr`, `import-signed` and a clean
  `verify`; etcd, Patroni and SPIRE stay down until the datastore CAs are
  pinned, then every node gets its certificates at the first try; after all
  nodes crash, unsealing is the only manual step. One node's SPIRE reconciler
  follows a repository on the fourth machine and all three servers hold the
  declared entry. The rollout gate's health
  check passes on the formed cluster and fails with a Patroni member stopped;
  the rollout lock and the revision reports work over the cluster's TLS etcd.
  Secure Boot and disk
  encryption are off, and the CA certificates are copied to the profile's
  default paths instead of pinned in a configuration and deployed.
- **`spire-db`** (4 VMs: three datastore nodes, each with etcd, Patroni and a
  SPIRE server, and one OpenBao): each node gets its certificates from
  `pki-etcd` and `pki-db`, self-signed CAs, and keeps the keys sealed to its TPM, which another TPM cannot
  open; etcd and Patroni form over mutual TLS with a synchronous standby; only
  the mapped certificate opens the database; etcd and PostgreSQL refuse the
  other's CA, another site's CA and a certificate under the offline root;
  Patroni's REST API requires a certificate of etcd's CA and `patronictl`
  reaches every member through it; the three SPIRE servers share it;
  after the leader crashes a replica takes over, entries are kept and writes
  resume; the old leader rejoins as a replica; a renewal reaches etcd,
  PostgreSQL and Patroni without a restart; with OpenBao down all three nodes reboot and the
  stack returns. The `spire` database and role are created by the test, as the
  day-0 ceremony would. Test names are pinned to IPv4, which the module's peer
  rules assume. It does not cover network partitions, certificate expiry or
  renewal of the node client certificate.

**The fast protocol check** (`bao-init-pgp`) is the one check that is not a VM
test: a host-side script derivation, no KVM, built by the CI lint job. It pins
the wrapped-init bootstrap protocol (design 12.7) against OpenBao 2.7.3 — test
PGP keys stand in for the roster operator keys (design 12.5 inventory shape),
the ceremony writes out the encrypted artifacts plus a key-free manifest, a 3×3
binding matrix proves per-recipient encryption and roster order, and threshold
unseal with the raw share content finishes the loop. Building the check runs it;
[OpenBao bootstrap](openbao-bootstrap.md) is the procedure companion.

Two more host-side checks follow the same shape. `bao-operator-listener`
(assumption A24) proves, against a **sealed** node, that a second listener with
`tls_require_and_verify_client_cert` and a client CA refuses a missing
certificate and a valid certificate from the transport CA, accepts a certificate
from that CA, and carries `init` and the threshold unseal, while the ordinary
listener needs no client certificate. A third listener whose trust pool is one
pinned self-signed leaf (A27) accepts that certificate while sealed and refuses
a same-CN impostor and an unpinned CA-signed certificate, and OpenBao cert auth
logs the pinned leaf in and refuses the impostor. `bao-pgp-key-types`
(assumption A26) proves that `init -pgp-keys` wraps shares to RSA-4096,
Curve25519 and NIST P-384 recipients, each holder opens their own artifact to
the 66-hex share, and two shares unseal; it also records the artifact sizes
(644, 213 and 277 bytes). `openbao-operator-option` evaluates the root OpenBao
module and asserts that the operator listener is absent by default, renders as a
second listener requiring a client certificate (its own ports, trust pool as a
systemd credential, firewall ports) when enabled, never changes the ordinary API
listener, and that enabling it without a trust pool is an assertion failure.
`operator-trust` builds the trust pool with `lib.mkOperatorTrust`: only pinned
operators' certificates, pins with colons or upper case accepted, a mismatching
certificate or a CA certificate fails the build, a missing, extra or empty set
fails evaluation, and `lib.mkFleet` `operatorTrustFile` enables the listener.
`tier1-reconciler` evaluates `mkFleet`: only the node named by
`spireReconcilerNode` runs the reconciler, which follows the `trust.pull`
repository unless the site says otherwise.

`tier1-anchors` evaluates the Tier 1 profile and `lib.mkBaoConfig`: etcd and
PostgreSQL take certificates from `pki-etcd` and `pki-db`, neither trusts the
offline root, a CA certificate the site pins reaches the node, and the mounts,
roles and policies match.
`inventory` derives the Tier 1 roster with `lib.mkInventory` from a fleet: the
nodes, URLs (`operator_url` only where the listener is enabled) and the SSH keys
come from the configurations, optional fields are absent, an `sshPub` that is
not the account's key fails evaluation, `urlHost` changes the URL host, the
shipped `trust-ops roster validate` accepts the file and `mkOperatorTrust` takes
the attrset. `write` renders `roster.json` and prints the pin that
`trust-ops --roster-sha256` accepts, and `check` passes for the committed roster
and fails, showing the diff, for a stale one. `trust-ops-tier0-offline` is the
one Nix-level check of the offline binary: it reads `Cargo.lock` and fails if
the `trust-ops-tier0` crate's dependency closure differs from the reviewed list
in `tests/trust-ops-tier0.crates`, which holds no network client and not the
online crate ([audit guide](../design/tier0/audit.md#dependencies)). After a
dependency change, read the new crate, then edit the list. The behaviour of the
tools is tested in Rust, where it runs with `cargo test` and in the package
builds: `crates/tier0/tests/cli.rs` drives the built `trust-ops-tier0` (pinned
validation against the exports with a chained audit log whose header carries the
hash of every input, refusals without the pin, the exports, the actor or the
ceremony directory, a stray file among the exports, a dev build refusing prod,
the shipped build having no `--degraded` option, unknown-holder and overlap
failures with the verdict audited, an overlap exception that warns), and
`crates/cli/tests/roster.rs` drives `trust-ops roster` (a leftover Tier 0
section refused, the identity-only export, no overwrite, no export from an
invalid roster), `crates/cli/tests/cli.rs` (a failure is a tagged `[ERROR]` line
on stderr with stdout empty, a verdict is on stdout, the roster read from the
site directory or the environment, a wrong pin refused, an unpinned roster
warned about). The operator's card identity is tested over the in-memory card:
the PIN is checked each time, a signature verifies against the card's key, a
wrong PIN counts down, only the P-384 scheme is offered and the PIN never shows
in a debug print. The real card has one `#[ignore]`d test
(`the_card_signs_a_digest_with_the_authentication_key` in
`crates/card/tests/hardware.rs`; it needs `TRUST_OPS_HW_PIV_PIN` and a touch).
The host check is unit-tested against a fake probe and a fake `/proc` and `/sys`
tree, because a build sandbox is not a ceremony host. The unit tests in
`crates/tier0/src/commands/ca` run `ca init` and `ca sign` in process over
in-memory cards, with real `gpg` holder keys. `crates/tier0/tests/refusals.rs`
drives the dev build (which the `trust-ops-tier0-ca` check builds and tests, and
the shipped binary is not) through the refusals that need no card.

Everything else about the ceremony runs on virtual cards, in the `lab-card`
check: `tests/virtual-cards/offline.py` (no card in the reader) and
`scenarios.py` (cards swapped by `lab/card`), with the certificates and wrapped
shares read by `openssl` and `gpg`, independent of the tool's own parsers.

Two checks run the card code against cards other than YubiKeys (design 4.1):
Nitrokey's OpenPGP (`opcard`) and PIV (`piv-authenticator`) applets as one
virtual card (`pkgs/virtual-card`).

- `virtual-card`: `cargo test`, no VM, run by CI. `crates/card` against the
  applets in process: PIV is selected and reports the serial; seven share-sized
  objects are written with the management key, are refused without it, and are
  read without it; `5f0100` style vendor object ids are refused by this applet;
  the OpenPGP touch mode and PIN tries are read; two fresh cards draw different
  random bytes; a card kept in one file holds its management key and objects
  across a restart.
- `piv-vpcd`: a VM with the applets behind `vpcd`, and the real `pcscd`, `gpg`
  and `scdaemon`. The dev build of `trust-ops-tier0` on its hardware path:
  `ca init` of the root and a transport CA on the card, then `ca sign`
  decrypting the root share on it, the management key and the PIN typed at the
  prompts. A wrong PIN signs nothing and leaves the card below the manifest's
  minimum of PIN tries, which refuses it until the right PIN is used. The test
  first replaces the factory 3DES management key by AES-256. It also runs the
  crate's hardware decrypt test on the card (two decryptions back to back, the
  card never reinserted) and kills a `ca sign` at work on the card, after which
  no `scdaemon` may remain.
- `lab-card`: the lab's [one-file cards](lab/tier0.md#cards) and `lab/card` on
  the same stack; the scenarios described above.
- `card-unseal`: a real OpenBao initialised to the keys of three one-file cards,
  and unsealed with `lab/card decrypt` piped to `trust-ops unseal submit`, again
  after a restart with another pair.
- `lab-ceremony`: the lab's [ceremony machine](lab/ceremony.md). The shipped
  `trust-ops-tier0`, no network, its host check passing: four custodians prepare
  their cards, the cards survive a power cycle, then `ca init` 3 of 4 and
  `ca sign` (refused without the recorded audit head, and with a stale one), the
  cards inserted one at a time as the tool asks for them.

The virtual card answers the touch itself, keeps its keys in software (a
Nitrokey 3 keeps PIV keys in a secure element) and says nothing about how a
YubiKey behaves. No Nitrokey has been tried.

The card layer (`crates/card`) is tested against an in-memory PIV card that
checks the framing a real card checks (chaining, TLV, the mutual management-key
handshake, write authentication), and the AES step against the FIPS 197 vector.
They run in the offline package's check (`trust-ops-tier0`), which links the
crate. Tests against a real YubiKey are `#[ignore]`d and need
`TRUST_OPS_HW_SERIAL` (and, for writing, `TRUST_OPS_HW_WRITE=1` and the
management key; for the decrypt path, a holder key whose encryption subkey is on
the card and its PIN); see the comments in `crates/card/tests/hardware.rs` and
in `gpg.rs` and `card/hw.rs`. They are not part of the Nix checks, because the
sandbox has no card. The `gnupg` the tests use is the dev shell's: the Ubuntu
2.4.8 `gpg` was seen to fail a software-key decrypt once `scdaemon` was
installed, and the package pins the Nix one. A whole flow on one real card runs
as `one_real_card_runs_the_whole_flow_with_threshold_one` in
`commands/ca/one_card.rs`. It needs `--features dev`, which lowers the threshold
floor to 1 (the roster validator and Shamir) and makes the Tier 0 binary refuse
prod; it is never in a release build. The test makes the root and a dev
transport CA on two PIV objects of the card (`TRUST_OPS_HW_ROOT_OBJECT`,
`TRUST_OPS_HW_OBJECT`), has the root sign the transport CA's request through a
`for_ca` ticket, has the transport CA sign a node, runs `verify` on the tree,
then `card list` and `card clear` on both objects. The card's decryption key
must be set to touch `on` (the root's policy), and the card is touched for the
root's signature. It changes no key, PIN or touch setting, and puts the old
content of both objects back. A run on the root is gated as prod whatever
`--env` says, so `--degraded` is refused for its cards, and so does a dev build.
A dev build may run the root's own `ca init` and `ca sign`, and marks the
certificate `(DEV)`, which the shipped `ca sign` refuses. The functional tests
and the lab run root ceremonies with the `TRUST_OPS_SIMULATED_ROOT_OK` hook,
which only a `dev` build reads. `trust-ops-e2e` drives the built `trust-ops` CLI
against a real OpenBao in two modes. With the operator listener (trust pool: the
operator's pinned self-signed certificate; the manifest names it as
`operator_url`): a client without a certificate refused by the tool,
`ceremony init` with Curve25519 recipients (ciphertext artifacts, key-free
manifest, a second init refused, owner-only artifact and audit modes, a reserved
operator name refused before any file exists), a holder-decrypted share piped to
`unseal submit` on stdin through the threshold, junk and ciphertext refused
before the network, and the per-ceremony audit logs verifying with no secret in
them and tampering detected. In the baseline mode a second node with only the
ordinary listener takes `ceremony init`, a refused re-init and the threshold
unseal with no client certificate at all, and its audit log records identity
`none`. The roster is the fleet's own: its nodes, URLs and ports are derived by
`lib.mkInventory` from an evaluated `mkFleet` configuration, and only the
operators' keys and the CA are filled in at run time. The operator's day runs
from the site directory, the environment variables and the roster pin, with one
step kept on `--manifest`; every stderr line is level-tagged and a refused run
prints no result. A last step crosses the tiers: `roster export-operators`
writes the export into a ceremony directory's `tier1/`, and the dev build of
`trust-ops-tier0` validates against it, passing for disjoint operators and
refusing (`E_OVERLAP_KEY`) when an operator's fingerprint is also a Tier 0
custodian's. `trust-ops` then validates the roster against
`roster export-custodians`' output and refuses the same overlap; `ceremony init`
records the export's hash, or `--no-custodians`, in its audit header.

## How a test is wired

Each node's NixOS config `imports` `self.nixosModules.default` (so a VM runs the
_same_ module code as the real hosts), the VM gets
`virtualisation.tpm.enable = true` (swtpm), and `testScript` is a Python script
driven by the NixOS test driver.

**Building a test runs it**: the derivation's build phase executes the driver; a
failing test fails the build, and a successful build's output is an empty
`vm-test-run-<name>` directory. `checks.x86_64-linux` contains all tests plus
the documentation checks.

## Interactive playground

`tests/playground.nix` reuses the `bao-cluster` VMs (3 TPM-backed OpenBao nodes
and an admin workstation, throw-away PKI) with an empty scenario. It is exposed
as `packages.x86_64-linux.playground`, not as a check.

```
nix build -L .#playground && ./result/bin/nixos-test-driver
>>> exec(driver.tests) # defines bootstrap() and friends in the REPL; boots nothing
>>> start_all()
>>> bootstrap()        # init node1, TPM-deliver the key, wait unsealed
>>> node1.shell_interact()
```

Use `exec(driver.tests)`, not `test_script()`: the driver runs the script in a
private namespace, so helpers such as `bootstrap` would never reach the REPL.
Boot logs print over the prompt after `start_all()`; the REPL still accepts
input, so type the next call and press Enter.

Other useful driver calls: `node.succeed("...")`, `node.crash()`,
`node.start()`. The same works for any test:
`nix build .#checks.x86_64-linux.<name>.driverInteractive`. There, call
`exec(driver.tests)` to run the whole scenario and keep the VMs up afterwards.

### Logging in

- **REPL:** `node1.shell_interact()` gives a root shell (leave with Ctrl-D).
- **QEMU console:** user `root`, empty password (set by the test driver).
- **SSH from the host:** each VM forwards its sshd to host loopback, root with
  an empty password. Throw-away VMs only; never copy this to a real host.

  | VM      | Host port |
  | ------- | --------- |
  | `node1` | 2201      |
  | `node2` | 2202      |
  | `node3` | 2203      |
  | `admin` | 2204      |

  ```
  ssh -p 2201 -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no root@127.0.0.1
  ```

  Inside a node, point the CLI at the cluster:
  `export BAO_ADDR=https://node1:8200 BAO_CACERT=<CA path>` (`bootstrap()`
  prints the root token).

### Keeping it running in tmux

The VMs live exactly as long as the driver process, so run it in tmux and
detach:

```
tmux new-session -d -s playground './result/bin/nixos-test-driver'
tmux attach -t playground     # detach again with Ctrl-b d
tmux kill-session -t playground   # tears the VMs down
```

Only one playground (or other interactive driver) can run at a time: all drivers
share `/run/user/$UID/vm-state-*` and the vde switch.

The real `trust-node-0*` configurations do not boot in a plain VM (lanzaboote,
placeholder hardware, real TPM and PKI), which is why the test VMs are the
playground.
