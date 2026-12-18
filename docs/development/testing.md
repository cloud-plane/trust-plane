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
  ring healing, a tampered node staying sealed while quorum survives, clean
  boot unsealing again.

**The fast protocol check** (`bao-init-pgp`) is the one check that is not a VM
test: a host-side script derivation, no KVM, built by the CI lint job. It pins
the wrapped-init bootstrap protocol (design 12.7) against OpenBao 2.7.3 — test
PGP keys stand in for the roster operator keys (design 12.5 inventory shape),
the ceremony writes out the encrypted artifacts plus a key-free manifest, a
3×3 binding matrix proves per-recipient encryption and roster order, and
threshold unseal with the raw share content finishes the loop. Building the
check runs it; [OpenBao bootstrap](../openbao-bootstrap/) is the procedure
companion.

Two more host-side checks follow the same shape. `bao-operator-listener`
(assumption A24) proves, against a **sealed** node, that a second listener
with `tls_require_and_verify_client_cert` and a client CA refuses a missing
certificate and a valid certificate from the transport CA, accepts a
certificate from that CA, and carries `init` and the threshold unseal, while
the ordinary listener needs no client certificate. A third listener whose
trust pool is one pinned self-signed leaf (A27) accepts that certificate while
sealed and refuses a same-CN impostor and an unpinned CA-signed certificate,
and OpenBao cert auth logs the pinned leaf in and refuses the impostor. `bao-pgp-key-types` (assumption
A26) proves that `init -pgp-keys` wraps shares to RSA-4096, Curve25519 and NIST
P-384 recipients, each holder opens their own artifact to the 66-hex share, and
two shares unseal; it also records the artifact sizes (644, 213 and 277 bytes).
`openbao-operator-option` evaluates the root OpenBao module and asserts that the
operator listener is absent by default, renders as a second listener requiring
a client certificate (its own ports, trust pool as a systemd credential,
firewall ports) when enabled, never changes the ordinary API listener, and that
enabling it without a trust pool is an assertion failure.
`operator-trust` builds the trust pool with `lib.mkOperatorTrust`: only pinned
operators' certificates, pins with colons or upper case accepted, a mismatching
certificate or a CA certificate fails the build, a missing, extra or empty set
fails evaluation, and `lib.mkFleet` `operatorTrustFile` enables the listener.
`trust-ops-tier0-offline` is the one Nix-level check of the offline binary: it
reads `Cargo.lock` and fails if the `trust-ops-tier0` crate's dependency
closure holds a network client crate or the online crate. The behaviour of the
tools is tested in Rust, where it runs with `cargo test` and in the package
builds: `crates/tier0/tests/cli.rs` drives the built `trust-ops-tier0` (pinned
validation against the exports with a chained audit log whose header carries
the hash of every input, refusals without the pin, the exports or the audit
options, prod refusing `--degraded`, unknown-holder and overlap failures with
the verdict audited, an overlap exception that warns), and
`crates/cli/tests/roster.rs` drives `trust-ops roster` (a leftover Tier 0
section refused, the identity-only export, no overwrite, no export from an
invalid roster). The host check is unit-tested against a fake probe and a fake
`/proc` and `/sys` tree, because a build sandbox is not a ceremony host.
`crates/tier0/tests/ca_init.rs` drives `ca init` over the software card
simulator (a `simulate` build, which the package build enables for its tests
and the shipped binary does not have) with real `gpg` holder keys: the shares
on the cards decrypt with the holders' keys, any threshold-sized quorum
reconstructs exactly the key of the certificate, and a missing card, an RSA
holder, an existing output, a passphrase layer, a wrong pin, an overlap or a
card weaker than the manifest's card policy (touch off or cached, too few PIN
tries, a blocked PIN) each leave nothing behind. `crates/tier0/tests/ca_sign.rs` drives `ca sign` against
CAs made by `ca init`: the chain root → transport CA → node certificate
verifies with each profile's extensions, and a stale card, a tampered object, a
wrong PIN, too few cards, a weak card among the quorum, a record that names another generation or disagrees
with the roster, tickets that do not match the request or the signer, a broken
proof of possession, the wrong CA certificate and a repeated ticket are each
refused with no certificate written; unit tests cover the reconstruction checks
(another generation, header, duplicate share, wrong key). `trust-ops-tier0-ca`
re-reads the same artifacts with `openssl` and `gpg`, independent of the tool's
own parsers. `crates/tier0/tests/card_cmds.rs` drives `card write|read|attest`
over the simulator: the round trip, a hash that is not the object's, a card
that is not a custodian's, bad object names, an existing output.

The card layer (`crates/card`) is tested against an in-memory PIV card that
checks the framing a real card checks (chaining, TLV, the mutual management-key
handshake, write authentication), and the AES step against the FIPS 197 vector.
They run in the offline package's check (`trust-ops-tier0`), which links the crate.
Tests against a real YubiKey are `#[ignore]`d and need `TRUST_OPS_HW_SERIAL`
(and, for writing, `TRUST_OPS_HW_WRITE=1` and the management key; for the
decrypt path, a holder key whose encryption subkey is on the card and its PIN);
see the comments in `crates/card/tests/hardware.rs` and in `ca/gpg.rs` and
`ca/hw.rs`. They are not part of the Nix checks, because the sandbox has no
card. The `gnupg` the tests use is the dev shell's: the Ubuntu 2.4.8 `gpg` was
seen to fail a software-key decrypt once `scdaemon` was installed, and the
package pins the Nix one.
A whole ceremony on one real card runs as `one_real_card_runs_init_and_sign_with_threshold_one`
in `commands/ca/one_card.rs`. It needs `--features one-card-test`, which lowers
the threshold floor to 1 (the roster validator and Shamir) and makes the Tier 0
binary refuse prod; it is never in a release build. The test runs `ca init` and
`ca sign` for a dev transport CA (so no touch setting changes), signs the CA's
request with a software root, and restores the PIV object it wrote. A run on
the root is gated as prod whatever `--env` says, so `--degraded` is refused
for it; the functional tests run the simulator's root ceremonies with the
`TRUST_OPS_SIMULATED_ROOT_OK` hook, which only a `simulate` build reads.
`trust-ops-e2e` drives the built `trust-ops` CLI against a real OpenBao in two
modes. With the operator listener (trust pool: the operator's pinned
self-signed certificate; the manifest names it as `operator_url`): a client
without a certificate refused by the tool, `ceremony init` with
Curve25519 recipients (ciphertext artifacts, key-free manifest, a second init
refused, owner-only artifact and audit modes, a reserved operator name
refused before any file exists), a holder-decrypted share piped to `unseal submit` on stdin through the
threshold, junk and ciphertext refused before the network, and the per-ceremony
audit logs verifying with no secret in them and tampering detected. In the
baseline mode a second node with only the ordinary listener takes `ceremony
init`, a refused re-init and the threshold unseal with no client certificate at
all, and its audit log records identity `none`.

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

  | VM | Host port |
  | --- | --- |
  | `node1` | 2201 |
  | `node2` | 2202 |
  | `node3` | 2203 |
  | `admin` | 2204 |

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

Only one playground (or other interactive driver) can run at a time: all
drivers share `/run/user/$UID/vm-state-*` and the vde switch.

The real `trust-node-0*` configurations do not boot in a plain VM (lanzaboote,
placeholder hardware, real TPM and PKI), which is why the test VMs are the
playground.
