---
title: "Root of Trust: Sites and Federation"
linkTitle: "Sites and Federation"
weight: 6
---

Part of the [Tier 1 design](index.md). Section numbers are global across the
parts of the Root of Trust design.

## 13. Sites and federation

**Status: partly implemented** ([13.7](#137-what-is-not-there-yet)).

### 13.1 Sites and trust domains

An **env** is a lifecycle stage: `prod`, `stage` or `dev`. A **site** is one
SPIFFE trust domain inside an env, with its own CAs and its own Tier 1: OpenBao,
SPIRE servers and SPIRE datastore. Sites share nothing that runs, and each must
keep working when the others are unreachable. Workloads of different sites still
call each other, so trust domains are connected by SPIFFE federation.

A site is usually a datacentre or cloud region. It does not have to be: what
makes a site is its own trust boundary, not its location. A service bound to an
env and not to a region, such as a cluster serving every region, can become a
site of its own later. Such a site is not planned, and where its CA key would
live is not designed. A shared cluster that only registers its own workloads for
IAM is not a site: it is an issuer outside the root of trust
([5.4](../identity-perimeter.md)).

```text
env prod                                      suffix prod.cloud (naming only)
  site-a.prod.cloud  <------ federation ------>  site-b.prod.cloud
  OpenBao, SPIRE                                 OpenBao, SPIRE
```

- The trust domain is `<site>.<env suffix>`, for example `site-a.prod.cloud`.
  SPIFFE allows `_` in a trust domain name, DNS host names do not, so use `-`.
- A trust domain is unique across all envs, and a site name within its env.
- The env suffix (`prod.cloud`) is a naming convention. It is **not** a trust
  domain: no SPIRE serves it and no CA is constrained to it. SPIFFE has no
  hierarchy of trust domains, so two sites of one env trust each other only
  through federation.
- **Nothing is authorized by the suffix.** Services, policies and registration
  entries name whole trust domains and SPIFFE IDs, never `*.prod.cloud`: a site
  added later would otherwise get access nobody granted.
- Workloads are defined per env and site. Sites of different envs never
  federate.
- **Nested SPIRE is not used between sites.** A nested server holds a signing CA
  for the whole trust domain, so one compromised site could issue identities of
  every other. It remains possible inside a site.

### 13.2 Trust anchor of a site

`pki-spire` stays an intermediate under the offline root, with its key generated
in the site's OpenBao and its certificate signed at the yearly ceremony
([4.1](../tier0/index.md)). What changes is where the SPIFFE trust bundle
**ends**.

- **Only the signed intermediate is imported** into the site's `pki-spire`
  mount, without the root certificate. The SPIRE `vault` UpstreamAuthority takes
  the last certificate of OpenBao's `ca_chain` as the bundle's authority and
  does not require it to be self-signed. The site's bundle is then the site's
  own intermediate (item A28).
- **No URI name constraint.** `rustls-webpki` does not implement URI name
  constraints and fails closed: under a URI-constrained intermediate it rejects
  every SVID, the permitted ones included (seen with 0.103.17; IAM verifies with
  the `spiffe` crate, which uses it). `openssl verify` and Go accept such a
  chain, so a test with only those does not show the fault.
- **DNS name constraint stays**: the permitted subtree is the site's trust
  domain name. It does not restrict URI names.
- **Separation between sites comes from the bundles.** A verifier checks an SVID
  against the bundle of the trust domain in the SVID's own SPIFFE ID, and
  against no other. Site A's key does not chain to site B's intermediate, so it
  cannot vouch for a `site-b` identity.
- `pathLenConstraint` of the root and of `pki-spire` are unchanged.

**Rule: no SPIFFE verifier uses the offline root as a trust anchor.** Without a
URI constraint, a verifier anchored at the root would accept any site's SVID for
any trust domain. Trust bundles come from SPIRE (Workload API and federation),
never from the root certificate on disk.

### 13.3 Federation

- **Peers are declared in the SPIRE server configuration** (`federates_with`),
  generated from one explicit list of sites in git, which assumes nothing about
  where a site runs, and reach the nodes like the rest of their configuration.
  Adding or removing a peer is a reviewed change approved by the trust plane
  (rule [2.2.6](../trust-model.md)).
- Each server offers its bundle on a bundle endpoint with the `https_spiffe`
  profile (port 8443). Every server of a site serves the same bundle.
- **The first bundle of a peer is set by an operator**, on both sides, and is
  the one manual trust step. The peer's authority is signed by the offline root,
  so the operator checks it against the pinned root certificate, and checks that
  its subject and DNS constraint name the expected site. After that the servers
  refresh bundles themselves.
- A registration entry that needs to call or be called across sites names the
  peer in `federatesWith`, and may name only declared peers. The workload then
  receives that peer's bundle.
- **Federation authenticates only.** Each service authorizes complete SPIFFE
  IDs, trust domain included.
- **OpenBao access stays inside the site.** Workloads present JWT-SVIDs to their
  own site's OpenBao; no OpenBao trusts another site's issuer.
- A broken link between sites leaves the cached bundles in use and does not
  touch identities inside a site.

### 13.4 Rotation and removal

- **Yearly renewal re-signs the same key** with the same subject
  ([4.1](../tier0/index.md)), so chains stay valid under the old and the new
  anchor certificate. The new certificate must reach every peer's bundle before
  the old one expires (item A29).
- **Importing the renewed certificate is not enough.** OpenBao adds it as a
  second issuer of the same key and keeps signing under the old one until the
  mount's default issuer is switched. SPIRE then picks it up at its next X.509
  CA rotation (`ca_ttl`), or at once with
  `spire-server localauthority x509 prepare` and `activate`.
- **A new key** for a site's `pki-spire` is a dual-trust rollover
  ([8.2](../resilience.md)): peers hold both authorities until no SVID chains to
  the old one.
- **A compromised site** is removed from every peer's list, and its bundle is
  deleted from their SPIRE servers. It can then authenticate to nobody outside
  itself. Until then it can forge only identities of its own trust domain,
  toward SPIFFE verifiers.

### 13.5 Which CA each verifier trusts

**A verifier trusts only the CA that issues what it should accept.** The offline
root records where a CA came from; it is never a verifier's trust anchor. A
verifier anchored at the root accepts everything any intermediate under it ever
signed, of every site and env: names repeat between sites, and name constraints
do not stop a client certificate that carries its name in the common name only.

| Verifier                                     | Trust anchor                  | Where the CA key lives                                   |
| -------------------------------------------- | ----------------------------- | -------------------------------------------------------- |
| etcd (server, peer), and its clients         | `pki-etcd`, per site          | self-signed, the site's OpenBao                          |
| PostgreSQL, and its clients                  | `pki-db`, per site            | self-signed, the site's OpenBao                          |
| OpenBao listener, Raft and certificate login | the site's transport CA       | offline, signed by the root (needed before OpenBao runs) |
| SPIFFE workloads                             | the site's `pki-spire` bundle | the site's OpenBao ([13.2](#132-trust-anchor-of-a-site)) |

- **Two CAs for the datastore**, so that SPIRE's database certificate does not
  open etcd, which decides which PostgreSQL leads. Only Patroni members hold a
  certificate of `pki-etcd`, so etcd's own authentication is not needed.
- **Self-signed, not an intermediate**: PostgreSQL does not accept an
  intermediate as an anchor (item A31). The issuing key is in OpenBao either
  way.
- **The public certificate is pinned configuration.** It is in the downstream
  repository and reaches the nodes like the rest of their configuration. A
  change to it is reviewed as a change to the manifest is.
- **Replacing a CA** takes three reviewed changes without stopping the cluster.
  The pinned file holds up to two certificates and their order is the
  declaration: the first signs, the second is only trusted.

  | Step      | Pinned file | What the operator does                                     | Result                    |
  | --------- | ----------- | ---------------------------------------------------------- | ------------------------- |
  | Introduce | old, new    | `bao generate-ca --next`, commit, deploy                   | all trust both, old signs |
  | Switch    | new, old    | commit, deploy, `bao apply`, renew node certificates       | new signs, both trusted   |
  | Retire    | new         | commit, deploy, `bao apply --prune` of the old issuer, key | the old key is destroyed  |

  Nodes are deployed one at a time: a changed CA file restarts etcd, Patroni and
  SPIRE there, and writes pause while they come back (under half a minute in
  `tier1-cluster`). `apply` switches the signer only between two declared CAs,
  and only the CA mounts of this table; it never deletes. Before retiring,
  `trust-node-certs check` on every node confirms that its certificates come
  from the CA that stays. A node warns, with a failed unit, when its signing CA
  has less than 60 days left. An expired CA is replaced by the same steps, with
  the datastore down until the switch.

  Removing a CA ends its trust at once; under a root anchor a replaced
  intermediate would stay trusted until it expires, unless revocation lists are
  configured.

- **Authorization stays by name** where the verifier has it (`pg_ident`), and
  host names are unique across sites, so that a name says which site.
- **Patroni's REST API** takes mutual TLS under `pki-etcd`.
- The firewall that admits a site's own peers stays. It is a second layer, not
  the separation.

### 13.6 What this changes elsewhere

- **Tier 0 manifest and ceremony.** `trust_domain`, the transport CA and
  `pki-spire` are per site. The manifest lists the sites of an env; each site's
  OpenBao makes its own `pki-spire` request, and the root signs one intermediate
  per site, without a URI constraint. A transport CA per env would let
  certificate login of one site accept a same-named node of another. The root
  does not sign a datastore intermediate: `pki-etcd` and `pki-db` are
  self-signed ([13.5](#135-which-ca-each-verifier-trusts)).

  ```json
  "envs": {
    "prod": {
      "card_policy": {},
      "sites": {
        "site-a": {
          "trust_domain": "site-a.prod.cloud",
          "piv_object": "5fc10e",
          "transport": { "threshold": 3, "holders": [] },
          "transport_names": { "dns_names": [] }
        }
      }
    }
  }
  ```

  |                      | One env-wide domain        | Per site                          |
  | -------------------- | -------------------------- | --------------------------------- |
  | CA label             | `prod-transport`           | `prod-site-a-transport`           |
  | `pki-spire` subject  | `<root> prod-pki-spire CA` | `<root> prod-site-a-pki-spire CA` |
  | commands and tickets | `--env prod`               | `--env prod --site site-a`        |

  The root, the custodians, the card policy and the optional admin CA do not
  change. The manifest's site name is the roster's `site`: a lowercase DNS label
  of at most 24 characters, and `<root> <env>-<site>-pki-spire CA` must fit the
  64 characters of a common name. CA subjects and the manifest hash are fixed at
  the production root ceremony.

- **Card objects.** Each site names the PIV object its transport CA's shares go
  to (`piv_object`; a holder may override it): no fixed table holds any number
  of sites. A card has 20 retired certificate objects, and the root and the
  admin CAs take four, so a custodian can hold shares for 16 transport CAs.

- **Tier 1.** `set-signed` for `pki-spire` imports the certificate alone.
  `trust.domain` is the site's trust domain.
- **Network** ([3.4](../architecture.md)): SPIRE servers of federated sites
  reach each other on the bundle endpoint.

### 13.7 What is not there yet

Implemented: the per-site manifest, transport CA and `pki-spire` of Tier 0
([13.6](#136-what-this-changes-elsewhere)), `bao import-signed` taking the
certificate alone ([13.2](#132-trust-anchor-of-a-site)), and of
[13.5](#135-which-ca-each-verifier-trusts) the two datastore CAs in the Tier 1
profile, `mkBaoConfig` and the lab. The lab has one site. `trust.spire` has no
federation setting.

Proven by VM tests, with the settings written in the test:

- `spire-federation`: two sites under one offline root, each with OpenBao, SPIRE
  server and agent (items A28 to A30). SQLite, a join token and virtual machines
  on one network.
- `spire-db`: etcd and PostgreSQL under their own self-signed CAs
  (`trust.spireDb.etcdTls`), refusing another site's CA, each other's and a
  certificate under the offline root (item A31). Patroni's REST API requires a
  certificate of etcd's CA.

Open:

- **`pki-operators`** has no verifier yet. Whatever takes its certificates
  anchors at it, not at the root ([13.5](#135-which-ca-each-verifier-trusts)).
- **Verifiers of OpenBao's server certificate** (Raft join, SPIRE, node renewal)
  still anchor at the offline root; the change to the site's transport CA is not
  tested.
- **Workload registration** is designed ([14](spire.md)) and not implemented.
