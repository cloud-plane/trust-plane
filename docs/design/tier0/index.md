---
title: "Root of Trust: Tier 0"
linkTitle: "Tier 0"
weight: 4
---

Part of the [Root of Trust](../../index.md) design. Section numbers are global
across the parts of this design.

## 4.1 Tier 0: root CA, hierarchy and escrow

Tier 0 is the offline root: the key every certificate of the trust plane comes
from, the CAs signed offline below it, the people who hold shares of those keys
and the ceremonies in which the keys exist. It is never on a network. Its place
among the tiers is [2.1](../trust-model.md), the threats each layer stops are
[2.3](../trust-model.md).

What the design protects, and how:

- **A CA key** exists whole only in the RAM of an air-gapped host, while a
  ceremony runs. At rest it is shares on the custodians' cards.
- **A share** is wrapped to its holder's on-card key: an export of the card
  yields ciphertext.
- **A signature** needs a quorum of holders present, each with a PIN and a
  touch, and an approved ticket that names the request.
- **The record** of a ceremony is public and hash-chained, so any member can
  check a copy with no card.

| Page                           | Section | Content                                     |
| ------------------------------ | ------- | ------------------------------------------- |
| [Hierarchy](hierarchy.md)      | 4.1.1   | Root, offline and online CAs, issuance      |
| [Share custody](custody.md)    | 4.1.2   | Shares on cards, rejected options           |
| [Custodians](people.md)        | 4.1.3   | Manifest, disjointness from Tier 1          |
| [Ceremonies](ceremonies.md)    | 4.1.4   | Rules, commands, ceremony directory, verify |
| [Ceremony host](host.md)       | 4.1.5   | Host check, dev builds, card access         |
| [Runbook](runbook.md)          |         | What to run, in what order                  |
| [CLI reference](cli.md)        |         | `trust-ops-tier0` commands and files        |
| [Audit guide](audit.md)        |         | For a reviewer of the code                  |

The procedures are rehearsed in the dev lab's
[Tier 0 page](../../development/lab/tier0.md); the tests are listed in
[testing](../../development/testing.md).
