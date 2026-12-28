---
title: "Root of Trust: Tier 1"
linkTitle: "Tier 1"
weight: 4
---

Part of the [Root of Trust](../../index.md) design. Section numbers are global
across the parts of this design.

## 4. Building the root of trust

Tier 1 is the online trust plane: the bare-metal hosts running OpenBao, the
SPIRE servers and their PostgreSQL and etcd. Its place among the tiers is
[2.1](../trust-model.md), and the offline root it hangs from is
[Tier 0](../tier0/index.md).

Tier 1 exists once per site ([13.1](federation.md)): each site has its own
OpenBao cluster, SPIRE servers and datastore. These pages describe one site.

| Page                                  | Section    | Content                                        |
| ------------------------------------- | ---------- | ---------------------------------------------- |
| [OpenBao](openbao.md)                 | 4.2        | Cluster, seal, Transit, KMS seal tokens        |
| [Nodes](nodes.md)                     | 4.3        | TPM policy, disk, unseal flow, node identity   |
| [Certificates](certificates.md)       | 4.4        | Certificate and identity lifecycle             |
| [Day-0 ceremony](day0.md)             | 4.5        | First provisioning of the cluster              |
| [Unseal models](unseal.md)            | 11         | Auto-unseal security models and options        |
| [Sites and federation](federation.md) | 13         | Trust domain per site, federation, anchors     |
| [SPIRE registration](spire.md)        | 14         | Entries: declaration, approval, pull and apply |
| [Operator tooling](cli.md)            | 12.1-12.8  | Ceremony and unseal driver                     |
| [Operator access](operator-access.md) | 12.9-12.10 | Transport, operator identity, certificates     |
