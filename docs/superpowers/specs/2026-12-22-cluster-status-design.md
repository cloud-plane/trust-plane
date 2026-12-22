# `trust-ops cluster status`

Status: implemented. Date: 2026-12-22.

## Problem

The health of the OpenBao cluster is read by `trust-lab` with its own API calls.
An operator of a real site has no command for it.

## Decision

One read-only command over every node of the roster.

```sh
trust-ops bao login --as alice --card-serial 1234 | trust-ops cluster status
```

- Without a token, per node: reachable under the pinned root, sealed, active or
  standby, version.
- With an operator token on stdin: Raft voters and autopilot (`bao-operator`),
  audit devices (`bao-verify`). No policy changes.
- `--unauthenticated` gives the node table only. It is a flag, so that a failed
  `login` in a pipe cannot pass as partial success.
- Exit 0 healthy; 2 something is wrong: a node unreachable or sealed, not one
  active node, a Raft voter missing or a member not in the roster, autopilot
  unhealthy, fewer than two audit devices; 1 could not check.
- No local audit file, as `node seal-status`; OpenBao audits the reads.
- A node's Raft id is its roster name, the default of `trust.openbaoRoot.nodeId`.

## Scope

The OpenBao API only. Secure Boot, TPM unlock, failed units, etcd, Patroni and
SPIRE stay with `trust-lab verify` over SSH: reading them from `trust-ops` would
give the tool host access to every node.

## Tests

Unit tests on the judgement; `trust-ops-e2e` for both modes, a refused token and
an unreachable node. `trust-lab verify` calls the command.
