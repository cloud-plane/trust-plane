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
>>> test_script()      # defines helpers only; boots nothing
>>> start_all()
>>> bootstrap()        # init node1, TPM-deliver the key, wait unsealed
>>> node1.shell_interact()
```

Other useful driver calls: `node.succeed("...")`, `node.crash()`,
`node.start()`. The same works for any test:
`nix build .#checks.x86_64-linux.<name>.driverInteractive`.

The real `trust-node-0*` configurations do not boot in a plain VM (lanzaboote,
placeholder hardware, real TPM and PKI), which is why the test VMs are the
playground.
