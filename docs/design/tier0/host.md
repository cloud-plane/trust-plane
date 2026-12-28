---
title: "Root of Trust: Tier 0 Ceremony Host"
linkTitle: "Ceremony host"
weight: 5
---

Part of the [Tier 0 design](index.md). Section numbers are global across the
parts of the Root of Trust design.

### 4.1.5 Ceremony host, dev builds and card access

**Crypto choices.** CA keys, signing and CSR signature checks use AWS-LC
(`aws-lc-rs`: FIPS 140-3 validated, fuzzed, partly formally verified), not
pure-Rust curve crates, which have no comparable public audit. X.509 and PKCS#10
DER structures come from the `x509-cert` and `der` types, PEM is read by
`rustls-pki-types`, and node and operator certificates are path-validated by
`rustls-webpki` (no CA certificate: it validates end entities only) both before
`ca sign` writes them and in `verify`. Neither brings in TLS. The output is
checked against `openssl` in a Nix interop check. Shares are wrapped by `gpg`,
the most scrutinised OpenPGP implementation, run as a subprocess with a cleared
environment, a fresh 0700 `GNUPGHOME` removed when the call ends, no dirmngr or
key lookup, the plaintext on stdin and the ciphertext on stdout, and the holder
key pinned by fingerprint and limited to Curve25519 or P-384 encryption subkeys.
The offline closure check bans network and TLS crates (the tier boundary), not
crypto crates.

**Host check.** `trust-ops-tier0` probes the Linux host before it trusts any
input: no network interface up (loopback excluded), no active swap, a zero
core-dump limit and Yama `ptrace_scope` of at least 2. A fact that cannot be
determined counts as a failure. The ceremony ISO hash check is not implemented
yet: the audit header records `iso: unchecked`.

**Degraded mode.** `--degraded` on Tier 0 bypasses the environment check for
testing only. Only a dev build (a build-time `dev` feature) has the option, it
is refused for prod, and it is recorded in the run's audit header and printed in
the transcript. The certificates a dev build makes are told apart by the root's
name, below. CI uses a dev build with virtual cards.

The root belongs to no env, so `ca init --ca root` and `ca sign --ca root` take
no `--env`; every other command requires it. `ca sign --ca root` then takes the
env of the CA it signs from the ticket, which the manifest must define; given
`--env` as well, it must agree with the ticket.

A dev build refuses prod and the root's cards, but may run the root's own
ceremonies (`ca init --ca root`, `ca sign --ca root`) so a rehearsal needs no
ceremony host. Its root certificate is named `<root_of_trust> Root CA (DEV)`;
`ca sign` accepts exactly the name its own build makes, so the shipped binary
refuses a dev root and a dev build refuses a prod one. A dev root is not trusted
anywhere a prod root is pinned: it is a different key and a different name.

#### Access to the cards

A share card is used through two applets, by two routes:

- **PIV** holds the wrapped share. The tool talks to it in-process over PC/SC,
  so no `ykman` is found through `PATH`; log lines name the equivalent `ykman`
  command and never run it.
- **OpenPGP** holds the key that opens the share. It is used only through `gpg`
  and `scdaemon`: an OpenPGP implementation inside the tool would be one more
  body of code to audit.

PC/SC gives the card to one program at a time, so a `gpg` of the user's own can
hold it. The tool therefore gives each call its own `GNUPGHOME`, stops that
home's `scdaemon` and `gpg-agent` even when the run is interrupted or killed,
and names the reader another program holds when the card cannot be opened. A run
that reached the PIN is never repeated. Details and limits:
[audit guide](audit.md).
