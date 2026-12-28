---
title: "Root of Trust: Operator Access and Certificates"
linkTitle: "Operator access"
weight: 9
---

Part of the [Tier 1 design](index.md). Section numbers are global across the
parts of the Root of Trust design.

### 12.9 Transport, operator identity and enrolment

**Transport.** Nodes accept SSH only from the bastion network with
`AllowTcpForwarding = false` (design 7.3), so `ssh -L`/`-J` are not available
and no custom relay runs on the bastions. The tool therefore reaches OpenBao by
**VPN-direct HTTPS** (rustls) to the node's API listener, or to the operator
listener when that optional hardening is enabled; the client keeps a `Transport`
trait as the seam, but only VPN-direct is implemented. TLS pins the site CA PEM
and the node name from the manifest: no trust-on-first-use, no system store; the
TLS stack is rustls with the aws-lc-rs provider (TLS 1.3 only, post-quantum
hybrid key exchange offered, used when the server's Go TLS stack negotiates it).
The software client identity (`--client-cert`/`--client-key`) exists for
development and tests; the card signer implements the same `ClientIdentity`
trait. The per-source firewall is split into `bastionSources` (SSH on 22 only)
and `apiSources` (the API ports: Raft peers, plus the VPN operator pools), so
VPN pools reach OpenBao without being granted SSH.

**Sealed-window exposure (baseline).** While sealed, OpenBao answers only
`init`, `unseal`, `seal-status` and `health`; everything else needs a token. By
default the tool sends `init` and `unseal` to the ordinary :8200 listener, which
requires no client certificate and is reachable only from `apiSources`.

- `unseal` is safe to leave unauthenticated: the share is the credential. It
  travels only to a server authenticated by the pinned transport CA over TLS
  1.3, and a caller without shares can only submit garbage or reset the
  progress, a nuisance during an attended ceremony that the tool's progress
  check shows.
- `init` is a race: whoever calls it first on an uninitialised node chooses the
  recipient keys and so receives the shares and the root token. The race is
  detected, not prevented. An "already initialized" refusal fails the ceremony,
  and the node is rebuilt and never reused; `enroll verify` additionally proves
  that the roster's holders can decrypt their own artifacts. The window is the
  attended init ceremony, and `sys/init` is refused for good afterwards.

**Operator listener (optional hardening, off by default).** A deployer who wants
a hardware-bound caller identity on the sealed endpoints enables a second
listener, on its own port, with `tls_require_and_verify_client_cert = true` and
`tls_client_ca_file` = the **pinned operator certificates** (the roster's public
PIV certificates, rendered into the node configuration). The server certificate
comes from the transport CA and is pinned by the client. The existing :8200
listener is unchanged for nodes, SPIRE and CI, which authenticate with
transport-CA certificates; a single listener would have to trust both. The
client certificate is verified in the TLS handshake, so it works while OpenBao
is **sealed**, and the certificate fingerprint is logged by the tool and by node
journald. An operator change is a reviewed roster change plus a configuration
deploy and a listener reload; removing a stolen card from the roster revokes it
at the next deploy, with no CRL. Cert auth (post-unseal) is a separate layer and
is not reused for the sealed window. Verified by a host test (an unauthenticated
client is rejected while sealed, an enrolled card is accepted) and assumptions
A24 (trust-pool mechanism) and A27 (a pinned leaf is accepted, an impostor with
the same CN is refused). The ordinary listener keeps working without a client
certificate, so the tool runs unchanged when the hardening is off. The module
exposes it as `trust.openbaoRoot.operatorListener` (`enable`, `port`,
`clusterPort`, `clientTrustFile`), and the manifest names it per node as
`operator_url` next to `api_url`: the tool uses `operator_url` when present and
refuses to connect without a client identity, and uses `api_url` otherwise. The
trust pool is rendered from the roster by `lib.mkOperatorTrust`, which refuses
any certificate that does not match its `operator_cert_sha256` pin.

**Next hardening: an admin CA (documented, not built).** A third offline CA,
signed by the root, 1 year, with the same Option A′ custody, signs the operator
PIV certificates. The listener, OpenBao cert auth and etcd/Patroni then trust
the CA instead of pinned leaves. It buys enrolment and renewal without a
configuration deploy on every node (a Tier 0 signing session instead) and a
dual-trust rollover. It costs one more CA key with a custodian quorum, a
threshold (proposed 3-of-8) and yearly renewal. Adopt it when operator churn or
node count makes the roster-and-deploy path a burden. The mechanism is the one
A24 already verifies; only the trust anchor changes from leaves to a CA.

**Client identity on the card.** PIV slot 9a holds a P-384 key generated on-card
with PIN and touch policies `ALWAYS`, plus the operator's certificate
(self-signed on the card, CN = person id, EKU `clientAuth`, validity 1 year,
design 7.2; signed by the admin CA instead under the next hardening). The tool
signs the TLS handshake with that key through the PIV applet over PC/SC (a
custom rustls signing key; no PKCS#11, no OpenSC), one connection per ceremony
so touch is prompted once. This is the **same** certificate used for OpenBao
cert auth after unseal, registered there as a pinned certificate.

**Enrolment.** One card ends up with three identities, all generated on-card:
the OpenPGP decryption key (share artifacts), the PIV 9a key and certificate
(mTLS and cert auth), and the FIDO2 `ed25519-sk` key (SSH, design 7.3).
Enrolment of a Tier 1 operator is complete only when all of the following pass,
in this order:

1. `enroll provision`: the holder sets PINs and a PIN-protected management key,
   generates the three keys with touch policies, has the card self-sign the slot
   9a certificate (CN, EKU `clientAuth`), and the tool records the attestation
   evidence for each key.
2. `enroll check`: two approvers verify the attestation chains, the touch
   policies, that the certificate carries the attested 9a public key, and the
   person's identity.
3. A reviewed pull request adds the roster entry (public data only: the
   certificate, its fingerprint, the OpenPGP key) and the SSH key; CI and NixOS
   deploy it. Cert auth roles are applied by CI from the roster as pinned
   certificates with `allowed_common_names`; with the operator listener enabled,
   the same certificate joins its client trust pool.
4. `bao init` wraps the shares to the roster's OpenPGP keys (design 12.7), then
   `enroll verify` checks that the holder decrypts their own artifact, submits
   its share while sealed (over mTLS when the operator listener is enabled), and
   logs in by certificate after unseal.

Under the admin-CA hardening there is one more step between 2 and 3: the CSR
goes to Tier 0 on removable media, the admin CA signs it in a signing session
(design 12.10), and `enroll import` writes the certificate to slot 9a; the
roster then pins the CA, not the leaf.

A custodian added after day 0 needs a `rotate-keys` run to the new roster
(existing holders submit their shares), because artifacts are fixed at init; a
leaving custodian triggers the same run within 30 days. Admin-only enrolment
(certificate and SSH key) is a light roster change in the baseline and a light
ceremony under the admin-CA hardening. Renewal is yearly: the same key and a new
self-signed certificate replaced in the roster (a re-issued certificate under
the admin CA, whose rollover keeps the old and new CA both trusted for the
dual-trust window). Revocation is removal from the roster and the cert-auth role
at the next deploy; a stolen card in the sealed window is cut off the same way,
with no CRL. The remaining question, the certificate TTL, is open item 10 in
design 10.

### 12.10 Certificate issuance

Offline CAs, their custody and the signing session are the
[Tier 0 hierarchy](../tier0/hierarchy.md). Node certificates are issued as
follows.

**Node certificates.** Each node's listener/Raft server key and client key are
generated in its TPM (design 4.3); `node-cert csr` emits a CSR (SAN = node name,
EKU serverAuth and clientAuth) and the transport CA signs it on Tier 0. The
listener key is today a plain file delivered through `LoadCredential`; whether
it too becomes TPM-generated is open item 11 in design 10.
