---
title: "Root of Trust: Assumptions to Verify"
linkTitle: "Assumptions"
weight: 11
---

Part of the [Root of Trust](../index.md) design. Section numbers are global
across the parts of this design.

## Appendix A: Assumptions to verify against deployed versions

Sections refer to these items by number. Each must be confirmed against the
deployed versions before the dependent part is built.

### OpenBao

- **A1.** Transit seal authenticates with a token only (no auth method);
  periodic-token renewal works for the seal; `token_bound_cidrs` is enforced
  ([4.2](tier1/openbao.md)).
- **A2.** Static-key or PKCS#11 seal availability, and the resulting
  recovery-key model ([4.2](tier1/openbao.md)).
- **A3.** Namespaces, if used to separate consumers.
- **A4.** JWT auth against the SPIRE OIDC discovery provider's JWKS
  ([5.1](identity-perimeter.md)).
- **A5.** Behaviour of `generate-root`, `operator rotate-keys` and
  `operator rotate` with the 1/1 Shamir seal ([7.4](administration.md),
  [8.3](resilience.md)); the legacy `operator rekey` endpoint is probed removed
  on OpenBao 2.7.3 (`PUT /sys/rekey/init` → 405).
- **A6.** Absence of control groups; the CI gate is used instead
  ([7.5](administration.md)).
- **A7.** Audit-device failover: requests continue while one of two devices is
  healthy ([7.7](administration.md)).
- **A8.** Rate-limit quotas per auth role or path ([3.4](architecture.md),
  [5.3](identity-perimeter.md)).

### SPIRE

- **A9.** Vault-compatible UpstreamAuthority plugin against OpenBao
  ([4.4](tier1/certificates.md)).
- **A10.** Maintained TPM node attestor (10, open item 3).
- **A11.** Bundle rotation across a changing upstream root
  ([8.2](resilience.md)).
- **A28.** OpenBao's `ca_chain` ends at an imported intermediate whose root was
  never imported, and SPIRE publishes it as the bundle
  ([13.2](tier1/federation.md)). **Verified** on OpenBao 2.7.3 and SPIRE 1.16.0
  by the `spire-federation` check; with the root imported too, the bundle is the
  root.
- **A29.** A renewed `pki-spire` certificate (same key) reaches agents and
  federated peers before the old one expires ([13.4](tier1/federation.md)).
  **Verified** by `spire-federation`, with the mount's default issuer switched
  and the SPIRE CA rotation forced. The wait for a rotation on schedule is not
  exercised.
- **A30.** The `spiffe` crate accepts federated bundles whose authorities are
  not self-signed ([13.3](tier1/federation.md)). **Verified** by
  `spire-federation` with `spiffe` 0.20 and `spiffe-rustls` 0.12, both ways; a
  certificate one site's `pki-spire` issues under the other's name is refused as
  `UnknownIssuer`.
- **A32.** `spire-server entry create` and `update` with `-data` keep a given
  entry ID, an update changes selectors and the SPIFFE ID in place, and a
  refused entry is reported only in its result status, the exit status being 0
  ([14.3](tier1/spire.md)). Seen on SPIRE 1.16.0 with SQLite; no check covers it
  yet.

### PostgreSQL/Patroni/etcd on NixOS

- **A12.** `services.patroni` options.
- **A13.** etcd reloading rotated TLS files on new connections.
- **A31.** etcd and PostgreSQL each accept only their own site's self-signed CA
  ([13.5](tier1/federation.md)). **Verified** on etcd 3.7.4 and PostgreSQL
  17.12; the CA separation by the `spire-db` check. PostgreSQL given an
  intermediate alone refuses its own certificates (tried by hand, no check).

### TPM and boot

- **A14.** Nothing in the boot chain (firmware, systemd, initrd) extends PCR 14
  (non-resettable, unused without shim) before the unseal step
  ([4.3](tier1/nodes.md)).
- **A15.** `systemd-measure` signed PCR 11 policy flow with lanzaboote on the
  chosen hardware ([4.3](tier1/nodes.md); open item 1).
- **A16.** TPM PKCS#11 provider with a PCR policy on the node client key
  ([4.3](tier1/nodes.md)).

### Hardware tokens (PIV data objects)

Items A17–A20 and A23 are verified before the first root ceremony (design 4.1
Option A′). Under wrapped-share custody secrecy does not ride on A17/A18 (it
rides on A23): shares are stored PGP-wrapped to the holder's OpenPGP key, so
even an unauthenticated object read yields ciphertext only. A17/A18 harden the
object layer (gating, friction); A19/A22 stay load-bearing for the share cards
(persistence, longevity, spares). Card-held custody of the unseal artifacts
remains a contingency (design 4.1.4); the externally stored PGP artifacts do not
depend on these items.

- **A17.** PIN-policy enforcement on PIV data objects in the Yubico-writable
  range (`5f0000`–`5fffff`). Tool surface verified on ykman 5.9.2:
  `objects export` reads unauthenticated first and retries with the PIN only on
  `SW 6982` (`SECURITY_CONDITION_NOT_SATISFIED`); `objects import` authenticates
  optionally (`--pin`, `--management-key`); data objects have no per-object
  policy flags (policies exist for `piv keys` only). Whether the firmware
  rejects unauthenticated reads/writes of custom-range objects is a hardware
  question; test with a throw-away object: export from a fresh session without a
  PIN, then PUT without the management key. Under wrapped shares (design 4.1) a
  negative result degrades the object layer to possession-only plus integrity
  hashes — friction, not secrecy. _Verified on a YubiKey 5 (firmware 5.8.0):_
  every probed id from `5f0000` to `5f8000` accepts a write after management-key
  authentication and refuses one without it (`SW 6982`); reads need neither PIN
  nor key. The object layer therefore gates writes and not reads, which wrapped
  shares tolerate. An object holds up to 3052 bytes, and writing an empty object
  deletes it. Shares now default to the retired certificate objects
  (`5fc10d`–`5fc113`); on the same YubiKey they were written, read back,
  decrypted and cleared.
- **A18.** Touch policy applicability to data objects (PIV touch is a key-usage
  feature; objects may be PIN-only). The control that matters is the OpenPGP
  decryption key's own touch policy
  (`ykman openpgp keys set-touch dec on|fixed`; touch is supported on the
  YubiKey 4/5 OpenPGP applet): verify it on the chosen model, and require
  `fixed` or `on`. _Verified on a YubiKey 5 (firmware 5.8.0):_ PIV data objects
  need no touch to read or write. With the decryption key's touch policy `on`, a
  decrypt through `scdaemon` with no touch fails with a timeout after about 14
  s, and succeeds once the card is touched. `fixed` was not tried, because it
  cannot be undone.
- **A19.** Object persistence across firmware upgrades, and token model
  longevity plus spare handling across the 10-year root validity
  ([4.1](tier0/index.md)). _Verified on a YubiKey 5 (firmware 5.8.0):_ an object
  of 1500 bytes and the on-card OpenPGP key (same fingerprint) survived
  unplugging and re-inserting the card. A firmware upgrade could not be tested:
  YubiKey firmware is not field-upgradable, so what matters is the model and
  firmware generation of the spares (A22).
- **A20.** `ykman piv objects` surface stability in the pinned toolchain:
  import/export of arbitrary objects, stdin/stdout piping and PIN flags
  (verified on yubikey-manager 5.9.2 from nixpkgs). The tool no longer drives
  `ykman piv objects`: `trust-ops-card` speaks the PIV applet over PC/SC, and
  its APDU layer is tested against an in-memory card and on a real YubiKey (a
  smaller rewrite of a 3052-byte object leaves no tail).

### Root signing and share cards (design 4.1)

- **A21.** Only if the touch-gated signing-token variant (design 12.8) is
  adopted: importing a recombined P-384 key with touch-always + PIN policy and
  per-signature touch confirmation through the PIV PKCS#11 interface
  (opensc/pkcs11-tool) on the chosen token model. The selected A′ path signs
  from ceremony RAM and does not depend on it.
- **A22.** Token longevity, spares and firmware-support horizon across the
  10-year root validity — load-bearing for the share cards (with A19's object
  persistence): a card nearing end of firmware support is re-shared before its
  objects mature out. Rollover and re-share cadence, and renewal-ceremony
  reproducibility ([4.1](tier0/index.md), [8.2](resilience.md)).
- **A23.** The OpenPGP decryption key generated on-card is non-exportable on the
  chosen firmware, and decryption requires the PIN (and touch, A18).
  Load-bearing under A′: the wrapped share and its key share one card, so
  secrecy depends on the key never leaving it. Keys must be generated on-card,
  not imported, since an imported key has an off-card copy. _Verified on a
  YubiKey 5 (firmware 5.8.0):_ a key made with `gpg --card-edit generate`
  reports `Origin: GENERATED`; one loaded from software reports `IMPORTED` and
  fails attestation. The attestation certificate of the generated key verifies
  under the card's OpenPGP attestation certificate (issued by Yubico's OPGP
  attestation CA; the chain to Yubico's root was not checked), and its public
  key equals the key `gpg` encrypts to. `gpg` can export only
  `gnu-divert-to-card` stubs for it, and a decrypt needs the PIN (a wrong one
  fails). Provisioning must therefore generate the key on the card and keep the
  attestation certificate with the roster.

### Operator listener and card identity (design 12.9)

- **A24.** OpenBao accepts a second listener with
  `tls_require_and_verify_client_cert = true` and a distinct
  `tls_client_ca_file`, enforced in the TLS handshake while the node is
  **sealed** (so `sys/unseal` and `init` are reachable only with a certificate
  from that trust pool). **Verified** on OpenBao 2.7.3 (software certificates, a
  CA as the pool) by the `bao-operator-listener` check: a missing or wrong-CA
  certificate is refused while sealed, a certificate from the pool's CA is
  accepted, `init` and the threshold unseal work through it. The second listener
  needs its own `cluster_address`. This is the mechanism of the optional
  operator listener (design 12.9) and of the admin-CA hardening.
- **A25.** A P-384 PIV key in slot 9a generated on-card with PIN and touch
  policies `ALWAYS` is attestable (`ykman piv keys attest`), and signs a TLS 1.3
  handshake through the PIV applet over PC/SC (the Rust card crate) on the
  chosen model, on Linux and macOS.
- **A26.** `bao operator init -pgp-keys` and `rotate-keys -pgp-keys` accept the
  OpenPGP recipient key type chosen for the cards. **Verified** on OpenBao 2.7.3
  for RSA-4096, Curve25519 and NIST P-384 recipients by the `bao-pgp-key-types`
  check (artifacts 644, 213 and 277 bytes). Whether the chosen YubiKey model can
  hold the key type on-card is the hardware part, with A23.
- **A27.** A **self-signed leaf** certificate placed directly in
  `tls_client_ca_file` is accepted as a client certificate (a chain of one), a
  different self-signed certificate with the same CN is refused, and OpenBao
  cert auth accepts the same leaf registered as a pinned certificate with
  `allowed_common_names`. **Verified** on OpenBao 2.7.3 (software certificates,
  `CA:FALSE` leaves) by the `bao-operator-listener` check: the pinned leaf is
  accepted while sealed, a same-CN self-signed impostor and a valid but unpinned
  CA-signed certificate are refused, and cert auth logs the pinned leaf in and
  refuses the impostor. The on-card key and certificate (A25) are the hardware
  part.
