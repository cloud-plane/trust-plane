---
title: "Root of Trust: Tier 0 CLI audit guide"
linkTitle: "Tier 0 audit guide"
weight: 11
---

Part of the [Tier 0 design](index.md). Section numbers are global across the
parts of the Root of Trust design.

This page is for whoever reviews `trust-ops-tier0`: what the crate is made of,
what it relies on, which measures it takes and where, and what it does not
protect against. How to run it is in the [Tier 0 CLI](cli.md); why it is built
this way is design 4.1, 7.6 and 12.

## Scope

| In scope                                      | Where                                                      |
| --------------------------------------------- | ---------------------------------------------------------- |
| The offline binary                            | `pkgs/trust-ops/crates/tier0`                              |
| Cards over PC/SC (PIV objects, OpenPGP state) | `pkgs/trust-ops/crates/card`                               |
| Manifest, Shamir, secret buffers, audit chain | `pkgs/trust-ops/crates/core`                               |
| How it is built and checked                   | `pkgs/trust-ops/default.nix`, `tests/trust-ops-tier0*.nix` |

`crates/cli` and `crates/bao` are the online tool. The offline binary does not
depend on them.

All three crates in scope forbid `unsafe` code. `unwrap` and `expect` are lint
warnings, and the Tier 0 crate documents every item, private ones too.

## What it protects

| Asset                                      | Where it exists                              | When                                                                                                                |
| ------------------------------------------ | -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| CA private key                             | RAM of the ceremony host                     | `ca init`: from generation until the certificate or request is made. `ca sign`: from combining to the one signature |
| Shares, plaintext                          | RAM, and the card's decryption through `gpg` | The same two windows                                                                                                |
| Shares, wrapped to one holder              | PIV data object on that holder's card        | At rest                                                                                                             |
| OpenPGP PIN                                | RAM, the pipe to `gpg`                       | One decryption                                                                                                      |
| PIV management key                         | RAM                                          | One card write                                                                                                      |
| The manifest, records, certificates, audit | The ceremony directory, public               | Integrity matters, secrecy does not                                                                                 |

## Trust boundaries

1. **The pinned manifest.** `tier0.json` is trusted only when its sha256 equals
   `--manifest-sha256`, which the operator brings from the signed commit
   (`commands/session.rs`). Everything else is checked against it.
2. **The ceremony directory is not trusted.** It is a clone of a repository.
   `ca sign` accepts a CA record or certificate only when the audit files say a
   `ca init` or `ca sign` made it, byte for byte (`commands/verify/ledger.rs`,
   `vouch`), and then checks it against the manifest (`ca/policy.rs`).
3. **The request and the ticket are not trusted.** The ticket is pinned by
   `--ticket-sha256`, the request by the hash in the ticket. Extensions come
   from the profile, never from the request.
4. **The card is not trusted to say what it holds.** Its object must hash to
   what the record names before it gets a PIN, its decryption key must be the
   holder's, and the rebuilt key must match the recorded public key.
5. **The operator** can refuse or interrupt, and chooses inputs. What they type
   does not override the manifest.

Trusted without check: the Linux kernel and the host image, `gpg`, `gpg-agent`,
`scdaemon`, `pcscd`, the card's firmware, AWS-LC, and the binary itself (the
ceremony ISO hash is not checked yet, and the audit header says
`iso: unchecked`).

## Code map

| File (under `crates/tier0/src`)                            | Responsibility                                                                                  |
| ---------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `main.rs`                                                  | Argument parsing and dispatch                                                                   |
| `commands/session.rs`                                      | Start of every command: inputs, pin, gate, host check, audit header                             |
| `commands/session/gate.rs`                                 | Which build and flags may act on which CA or object                                             |
| `hostcheck.rs`                                             | Network, swap, core dumps, ptrace                                                               |
| `commands/audit_log.rs`                                    | One audit file per run, chain order across runs, clock rules                                    |
| `commands/entries.rs`                                      | The typed audit entries that are read back                                                      |
| `commands/ca/init.rs`                                      | Check cards, generate, split, wrap, stage, restore on failure                                   |
| `commands/ca/sign.rs`, `sign/quorum.rs`, `sign/publish.rs` | Vet without the key, gather the quorum, issue, write                                            |
| `commands/verify.rs`, `verify/ledger.rs`                   | Check a ceremony directory, and `vouch` for `ca sign`                                           |
| `commands/card/`, `commands/roster/`, `commands/env/`      | Object commands, roster commands, host check                                                    |
| `ca/policy.rs`                                             | Everything that may be signed: ticket, record, CA certificate. Shared by `ca sign` and `verify` |
| `ca/x509.rs`, `ca/path.rs`                                 | Certificate and request encoding and checks; TLS path validation                                |
| `ca/key.rs`, `ca/share.rs`, `ca/object.rs`, `ca/record.rs` | CA key, share encoding, card object tag, public record                                          |
| `card/`                                                    | The card interface, the hardware backend, the in-memory test double                             |
| `gpg.rs`                                                   | The only place a subprocess is started                                                          |

The order inside `ca sign` is the security property, and reads top to bottom in
`commands/ca/sign.rs`: load and hash the inputs, ticket pin, audit (`vouch`),
vet without the key, reserve the output, quorum, host check again, combine,
issue, validate, publish.

## Dependencies

The dependency closure of the offline binary is a reviewed list,
`tests/trust-ops-tier0.crates`. The `trust-ops-tier0-offline` check fails when
`Cargo.lock` holds a crate that is not listed, or lacks one that is, so no HTTP,
TLS or SSH client can be linked in unnoticed. The list names crates;
`Cargo.lock` pins their versions and hashes, and a version bump is reviewed as a
change to the lock file.

The direct dependencies and what each is used for:

| Crate                               | Used for                                                                                           |
| ----------------------------------- | -------------------------------------------------------------------------------------------------- |
| `aws-lc-rs`                         | P-384 key generation and ECDSA signing (vendored AWS-LC); AES for the PIV management-key handshake |
| `x509-cert`, `der`                  | Encoding and parsing certificates and requests                                                     |
| `rustls-webpki`, `rustls-pki-types` | Validating a node or operator certificate as a TLS peer would                                      |
| `pcsc`                              | The local `pcscd` socket                                                                           |
| `getrandom`                         | Shamir coefficients, serial numbers, set ids, card challenges                                      |
| `sha2`, `hex`, `base64`             | Hashes, hex, PEM                                                                                   |
| `zeroize`                           | Wiping secret buffers                                                                              |
| `rpassword`                         | Reading the PIN and management key with echo off                                                   |
| `serde`, `serde_json`               | Manifest, ticket, record, audit lines                                                              |
| `clap`                              | The command line                                                                                   |
| `tempfile`                          | The throwaway `GNUPGHOME`                                                                          |
| `thiserror`                         | Error types                                                                                        |

Shamir secret sharing over GF(256) is written in this repository
(`crates/core/src/shamir.rs`, with known-answer and every-subset tests). It is
the one cryptographic primitive here that is not a library's.

### External programs

`gpg`, `gpgconf` and `/bin/sh` are the only programs started (`gpg.rs`). The Nix
package compiles the store path of `gpg` into the binary, so `PATH` does not
choose it. Each call gets a cleared environment, a fresh `GNUPGHOME` that is
removed afterwards, no `dirmngr` and no key lookup. Holder keys are pinned by
fingerprint and limited to Curve25519 or P-384. `scdaemon` is used only for a
decryption, through `pcscd`, on the one reader that holds the card, and only its
OpenPGP application is enabled.

A shell in its own process group waits beside each `GNUPGHOME` and stops its
`scdaemon` and `gpg-agent` when the tool's end of its pipe closes, so an
interrupted or killed run leaves none holding the card. The directory itself
stays behind then. When `gpg` cannot open the card, the tool looks for it over
PC/SC, names the reader another program holds, and tries once more if the card
was let go meanwhile; a run that reached the PIN is never repeated.

`ykman` is named in the log lines, as the equivalent of each card operation, and
is never run.

## Measures

### Secrets in memory

- Secret buffers are `Secret` or `Zeroizing`: wiped on drop, not printable, not
  serialisable.
- Buffers that hold a key, a share or a PIN are allocated at their final size. A
  growing `Vec` would leave copies in freed memory.
- `gpg`'s plaintext is read into one fixed 64 KiB buffer; more is an error.
- The PIN goes to `gpg` on standard input, never as an argument, a file or an
  environment variable.
- Pages are **not** locked. The host check refuses swap and core dumps instead.

### Before a secret is used

- Host check at the start and again before the key exists: no interface up
  except loopback, no active swap, `RLIMIT_CORE` 0 and a `core_pattern` that is
  not a pipe (a pipe ignores the limit), `ptrace_scope` 2 or more. A fact that
  cannot be read is a failure.
- `ca sign` prints what is about to be signed, with the ticket's hash, before
  each card is asked for. The PIN is the holder's approval of that text.
- A card weaker than the manifest's policy (touch, PIN tries left) is refused
  before a PIN is sent.
- The output directory is created before any PIN, so an unwritable tree costs no
  PIN try.
- The shipped binary refuses the factory PIV management key.

### `ca init`

- Every card is checked before the key is generated: policy, what its object
  holds, and that its decryption key is the one the manifest wraps to.
- Trial reconstruction, covering every share, before anything is written.
- Each object is read back after writing. A failure at any later step (a card,
  an output file, the record, the audit entry) puts the previous content back on
  the cards already written, and names any card it could not restore.
- A failed run removes `ca/<label>/`: it leaves nothing `ca sign` would use, and
  nothing in the way of the next run.

### One ticket, one certificate

- `issued/<ticket id>/` must not exist, and the audit must not say the id signed
  before, so removing the directory does not free it.
- `verify` reports an id that two certificates were signed under.

### The audit log

- One file per run, `audit/<time>-<operation>….jsonl`, created new and synced
  per line. Each line carries the hash of the one before.
- Each run's header names the previous run and its last hash. Runs are ordered
  by that chain, not by their timestamps.
- A run with a clock that is unset, or more than ten minutes behind the newest
  run, is refused; `--accept-clock-step` overrides and is recorded.
- Entries reject secret-named keys and secret-shaped text.
- A line cut short by a crash is ignored and reported by `verify`.
- A run holds an exclusive lock on `audit/`, so two on one host cannot follow
  the same run. Across clones, `ca sign` requires the head the witnesses
  recorded, so a clone that is behind signs nothing. Two clones merged anyway
  fork the chain, and
  [one side is discarded](cli.md#discarding-a-forked-ceremony).
- Of a sub-CA's certificates only the newest logged one is accepted.

The chain is **not signed**. Whoever can rewrite every file of a clone can
rewrite it consistently. What tells the difference is the head hash the
witnesses record and sign: give it to `verify --audit-head` and to
`ca sign --audit-head`, which requires it. `ca init` and the `card` commands do
not check it.

### Dev builds

The `dev` Cargo feature is a compile-time switch: `--degraded` and the threshold
floor of 1 do not exist in the shipped binary. A dev build refuses `--env prod`,
refuses card objects that hold a root or prod share, marks every audit header
`dev_build`, and marks a root it makes `(DEV)`, which the shipped binary
refuses. The whole table is in `commands/session/gate.rs`.

`TRUST_OPS_SIMULATED_ROOT_OK` lets the tests of a dev build act on the root's
objects of virtual cards. The shipped binary does not read it.

## Exit and failure behaviour

Every check fails closed: a refusal exits non-zero, after the reason was written
to the audit file when one exists. A certificate whose audit entry cannot be
written is deleted again.

## Residual risks

- **The host is trusted.** A compromised ceremony host, or a compromised binary,
  can show one thing and sign another. Reproducible builds, the ISO procedure
  and witnesses are the controls; the tool does not check the ISO yet.
- **The approved ticket hash is only as good as its channel.** It must reach the
  custodians apart from the ceremony directory.
- **The audit chain is unsigned**, see above. Without `--audit-head` a run cut
  off the end does not show.
- **`vouch` checks the CAs a signature rests on** (the signer, the root, the CA
  being certified), not the whole tree. Run `verify` for that.
- **Host checks are point-in-time.** A network brought up during a PIN prompt is
  caught only by the second check.
- **Memory is not locked**, and copies inside AWS-LC, `gpg`, kernel pipe buffers
  and the terminal library are outside this code's control.
- **`gpg` and `scdaemon` handle the plaintext share** during decryption.
- **No re-share command.** Replacing a card means `ca init`, a new CA key.
- **`passphrase_layer` is not implemented**; a manifest that asks for it is
  refused.
- **No card other than a YubiKey has been tried**, and the tests against a real
  card are run by hand.

## How it is tested

What runs where is in [Testing](../../development/testing.md). In short: unit
tests with in-memory cards and real `gpg` keys; the dev and shipped binaries'
refusals; `lab-card` and `piv-vpcd` on virtual cards; `lab-ceremony` with the
shipped binary on a machine that passes the host check; and
`trust-ops-tier0-offline` for the dependency list.

To review a build yourself:

```sh
nix build .#checks.x86_64-linux.trust-ops-tier0-offline
nix build .#checks.x86_64-linux.trust-ops-tier0-ca
nix build .#trust-ops-tier0
```

## Internal review of December 2026

An internal review of the CLI listed these weaknesses. All are addressed; the
table says how, so that a later review can check them again.

| Weakness                                                               | Treatment                                                  |
| ---------------------------------------------------------------------- | ---------------------------------------------------------- |
| The root could be made to sign a swapped request                       | `vouch` requires an audited `ca init` of every CA involved |
| Custodians did not see what they authorised; ticket not authenticated  | Printed before each PIN; `--ticket-sha256`                 |
| Key and share copies left in freed memory                              | Buffers sized once and wiped                               |
| A reused ticket id could hide an issuance                              | Ids are checked against the audit                          |
| A dev build could act on a prod CA's card object                       | Root and prod objects count as prod                        |
| One wrong clock broke the audit order for good                         | Chain order; unset or old clock refused                    |
| No trial reconstruction, no check of the card's decryption key         | Both before any write                                      |
| Avoidable failures after PINs                                          | TTL, CA signature, names and ids checked before            |
| A failed `ca init --replace` could destroy old shares                  | Old content is restored                                    |
| Host checked once; piped `core_pattern` accepted                       | Checked again; pipe refused                                |
| `gpg` chosen by `PATH`; factory management key accepted                | Path compiled in; key refused                              |
| `root_of_trust` could escape a path; fingerprints with spaces accepted | Both validated                                             |
| Audit files not synced; authority key id not checked                   | Synced; checked                                            |
| Issuance rules written twice                                           | One function, `ca/policy.rs`                               |
