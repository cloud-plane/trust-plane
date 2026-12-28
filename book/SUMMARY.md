# Summary

[Introduction](index.md)

# Design

- [Trust model](design/trust-model.md)
- [Architecture](design/architecture.md)
- [Tier 0: the offline root](design/tier0/index.md)
  - [Hierarchy and offline CAs](design/tier0/hierarchy.md)
  - [Share custody](design/tier0/custody.md)
  - [Custodians and the manifest](design/tier0/people.md)
  - [Ceremonies and audit](design/tier0/ceremonies.md)
  - [Ceremony host and card access](design/tier0/host.md)
  - [Ceremony runbook](design/tier0/runbook.md)
  - [CLI (trust-ops-tier0)](design/tier0/cli.md)
  - [Audit guide](design/tier0/audit.md)
- [Building the root](design/building.md)
- [Identity perimeter](design/identity-perimeter.md)
- [KMS perimeter](design/kms-perimeter.md)
- [Administration, access and audit](design/administration.md)
- [Resilience and recovery](design/resilience.md)
- [FIPS and crypto inventory](design/crypto-inventory.md)
- [Decisions and open items](design/decisions.md)
- [Unseal models](design/unseal-models.md)
- [Operator tooling](design/operator-tooling.md)
- [Sites and federation](design/federation.md)
- [Workload registration](design/workload-registration.md)
- [Assumptions to verify](design/assumptions.md)

# Development

- [Overview and workflow](development/overview.md)
- [Repository and module merge](development/repository.md)
- [TPM tools](development/tpm-tools.md)
- [Tier 1 CLI (trust-ops)](development/tier1-cli.md)
- [OpenBao bootstrap (day-0)](development/openbao-bootstrap.md)
- [Operator unseal (M-of-N manual)](development/operator-unseal.md)
- [Node operations](development/node-operations.md)
- [Dev lab (three virtual nodes)](development/lab/index.md)
  - [Tier 1: build the nodes](development/lab/tier1-build.md)
  - [Tier 0: the offline root](development/lab/tier0.md)
  - [The ceremony machine](development/lab/ceremony.md)
  - [Tier 1: initialise the cluster](development/lab/tier1-init.md)
  - [Tier 1: day 2](development/lab/tier1-day2.md)
  - [Drills](development/lab/drills.md)
- [Testing and playground](development/testing.md)
- [Continuous integration](development/ci.md)
- [Extending the project](development/extending.md)
- [Consuming trust-plane](development/consuming.md)
- [Building the documentation](development/docs.md)

# Reference

- [NixOS options (`trust.*`)](options.md)
- [Roadmap and test status](ROADMAP.md)
