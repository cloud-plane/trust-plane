---
title: "Root of Trust: Certificate Lifecycle"
linkTitle: "Certificates"
weight: 3
---

Part of the [Tier 1 design](index.md). Section numbers are global across the
parts of the Root of Trust design.

### 4.4 Certificate and identity lifecycle

| Consumer                                     | Source                                                                                    | TTL                     | Renewal                             |
| -------------------------------------------- | ----------------------------------------------------------------------------------------- | ----------------------- | ----------------------------------- |
| OpenBao listener, node client                | offline transport CA                                                                      | 1 year                  | annual ceremony, reload             |
| PostgreSQL, etcd, SPIRE-to-DB clients        | `pki-etcd`, `pki-db` ([13.5](federation.md))                                              | 7 days                  | timer at 1/3 remaining, reload      |
| Human operator certs                         | `pki-operators`                                                                           | <= 8 hours              | re-issued by the person after login |
| SPIRE server signing CA                      | `pki-spire` via UpstreamAuthority (Vault-compatible plugin, [item A9](../assumptions.md)) | 7-14 days               | SPIRE at half-life                  |
| X.509 SVIDs (Raft mTLS, SQL mTLS, workloads) | SPIRE                                                                                     | 1 hour default          | SPIRE agent                         |
| JWT-SVIDs to OpenBao                         | SPIRE                                                                                     | minutes, audience `bao` | per request                         |

Keys and certificates live in tmpfs (`0600`) except TPM-resident keys; OpenBao
Agent templating renews them and alerts at 50% TTL consumed without renewal.

The PostgreSQL, etcd and SPIRE-to-DB certificates are the exception, because the
cluster must come back while OpenBao is down. Each node generates the key, has
`pki-etcd` or `pki-db` sign the request, and stores the key sealed to its TPM
(PCR 7). It is unsealed to tmpfs at boot without calling OpenBao, and a timer
renews it, so an outage of up to a third of the TTL (about two days) is
survived, reboots included. The timer logs in to OpenBao only when a certificate
is due, so a sealed OpenBao is no failure until then; a login that no longer
works shows at the same point. The keys cannot stay inside the TPM: etcd reads
them as files.
