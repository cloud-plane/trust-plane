---
title: "Root of Trust: Tier 0 Hierarchy"
linkTitle: "Hierarchy"
weight: 1
---

Part of the [Tier 0 design](index.md). Section numbers are global across the
parts of the Root of Trust design.

### 4.1.1 Hierarchy and offline CAs

- **Root CA:** ECC P-384, 10-year validity. How its key is generated and kept is
  [share custody](custody.md).
- **Other offline CAs:** the Bao transport CA (1 year, signed by the root) uses
  the same Option A′ with **its own** split, threshold and PIV object per card —
  proposed 3-of-8, since it is signed rarely and mid-year sessions (a replaced
  node) must stay feasible. An admin CA with the same custody is the documented
  next hardening, not part of the baseline (design 12.9). The Tier 0 custodians
  and the Tier 1 operators are **disjoint sets**; a person in both (an explicit
  exception) holds two physical cards, one per tier ([4.1.3](people.md)).
  Signing reconstructs only the CA needed; the signer applies name constraints,
  EKUs, TTL and the CA flag itself and never trusts what a CSR requests. Yearly
  renewal re-signs the same key.
- **PKI hierarchy:**

```text
Offline Root (10y)
 |- Bao transport CA (offline, 1y)       Bao TLS + node client certs
 |- Admin CA (offline, 1y, optional)     human admin client certs (next hardening)
 |- pki-operators intermediate (1y, in Bao)  human operator certs (<= 8 h)
 '- pki-spire intermediate (1y, in Bao)  SPIRE UpstreamAuthority

Self-signed, in each site's OpenBao, outside the root (13.5)
 |- pki-etcd  etcd and Patroni
 '- pki-db    PostgreSQL, its replication and SPIRE's database client
```

No verifier trusts the offline root itself; each trusts the CA that issues what
it should accept ([13.5](../tier1/federation.md)). The transport CA and
`pki-spire` exist once per site ([13.6](../tier1/federation.md)).

`pki-operators` is separate from the datastore CAs because operator certificates
are issued to people on demand, while infrastructure certificates are issued to
services; a misused operator role must not be able to mint a service identity.

- Intermediate keys are **generated inside OpenBao**
  (`intermediate/generate/internal`); only the CSR leaves — carried to Tier 0 on
  removable media, never over a network — and only the signed certificate is
  imported (`intermediate/set-signed`). Each is **name-constrained** (the site's
  trust domain as a DNS name for `pki-spire`, with no URI constraint,
  [13.2](../tier1/federation.md); operator name space for `pki-operators`; the
  site's node names for the transport CA).
- Each verifier trusts the CA that issues what it accepts
  ([13.5](../tier1/federation.md)). Most (rustls, SPIFFE libraries, PostgreSQL
  as configured here) check no CRL, so a compromised CA is handled by
  **dual-trust rollover ([8.2](../resilience.md))**, not CRL. Short leaf TTLs
  bound the exposure meanwhile.

**Offline CAs (two, plus one optional):** the root (10 years) and the Bao
transport CA (1 year, signed by the root). The admin CA (1 year, signed by the
root) exists only under the admin-CA hardening (design 12.9); the baseline has
no such key. **Online CAs (four):** the `pki-operators` and `pki-spire`
intermediates and the self-signed `pki-etcd` and `pki-db`, keys generated in
OpenBao. Signers: the root signs the transport CA, the admin CA (when present)
and the two intermediates (annual ceremony); the transport CA signs node server
and client certificates; the admin CA, when present, signs operator certificates
(otherwise the operators' certificates are self-signed and pinned).

**CA names.** `root_of_trust` names the trust domain, and a CA certificate's
subject is `CN=<root_of_trust> Root CA` for the root and
`CN=<root_of_trust> <env>-<site>-transport CA` for a site's and
`CN=<root_of_trust> <env>-admin CA` for an env's, so the common name cannot be
set per CA. An optional `ca_names` `{organization, unit, country}` adds the
parts of a subject a relying party expects:
`CN=..., OU=<unit>, O=<organization>, C=<country>`, encoded in the order `C`,
`O`, `OU`, `CN`. `country` is two upper-case letters, a `unit` needs an
`organization`, each value is at most 64 characters, and characters that would
need escaping in a distinguished name are refused. The parts go into the root's
subject and issuer, the env CAs' requests and the certificates the root issues
for them; a node's or an operator's subject stays the common name alone, and its
issuer is the CA's full name. `ca sign` accepts a CA certificate only with
exactly the subject the pinned document yields, so the parts are fixed at the
root ceremony: adding or changing them later makes the CAs made before refuse to
sign, and the CAs are made again.

**Signing session.** `ca sign` reconstructs only the CA it needs. Before signing
it validates the CSR against the roster and policy, **applying name constraints,
EKUs, TTL and the CA flag itself** and never trusting the extensions the CSR
requests. The person being enrolled may not be among the custodians authorising
their own certificate (automatic with disjoint sets). Requests are batched into
a pending-CSR queue to limit the sessions needed. Yearly renewal re-signs the
same CA key with a new certificate, so the shares are unchanged and certificates
issued earlier still chain; the key rotates only on compromise or card end of
life, through a re-share or dual-trust rollover.
