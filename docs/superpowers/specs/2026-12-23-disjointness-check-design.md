# Where the custodian and operator disjointness check runs

Status: implemented. Date: 2026-12-23. Changes design 12.5 and
12.10 (`docs/design/operator-tooling.md`).

## The rule

Tier 0 custodians and Tier 1 operators are disjoint sets: no shared person,
OpenPGP fingerprint or card serial. A custodian quorum can then forge neither an
unseal share nor SSH access, and a lost card is recovered within its own tier.
The rule itself, the `overlap_exceptions` entry and the findings
(`E_OVERLAP`, `E_OVERLAP_KEY`, `E_OVERLAP_CARD`) do not change here.

## Problem

Only `trust-ops-tier0` checks the rule, from the operator exports in the
ceremony directory's `tier1/`, and it refuses to run without one.

- **Nothing in Tier 1 runs it.** Operators change in Tier 1. The export is
  copied into the ceremony directory by hand, so a custodian who becomes an
  operator passes until someone exports again and runs a Tier 0 command.
- **The dependency is backwards.** The root is made first, possibly before any
  operator exists. The first ceremony, and every rehearsal, needs a made-up
  export.

## Design

Check in both tiers, each against what the other publishes.

### Tier 1 gains the check

`trust-ops-tier0 roster export-custodians --out FILE` writes, without a card:

```json
{
  "version": 1,
  "custodians": [{ "name": "...", "fingerprint": "...", "card_serial": "..." }],
  "overlap_exceptions": [{ "name": "...", "reason": "..." }]
}
```

It is public data, the same class as the operator export. It is committed to the
site directory as `custodians.json`.

`trust-ops` compares the roster with it in `roster validate`,
`roster export-operators` and `ceremony init`, and in any later command that
wraps a share to an operator's key. The comparison is the one in
`core/roster/cross.rs`, used from the other side.

A missing `custodians.json` is refused. A site with no Tier 0, such as a test,
passes `--no-custodians`, refused when the file exists; `ceremony init` records
it in the audit header. The file is read from beside the roster.

### Tier 0 keeps the check and stops requiring exports

With exports in `tier1/`, nothing changes. Without any, the tool still refuses,
unless the run passes `--no-tier1-exports`. The audit header records the flag
beside the export count. The flag is refused when exports exist, so it cannot be
used to skip a check. `verify` takes the same flag for such a tree.

## What each side guards

The Tier 1 check catches mistakes at the time an operator is added. It is not a
control against operators: they run the tool and can edit `custodians.json`.
Review of the commit is what protects that file.

The Tier 0 check stays the control. People other than the operators run it,
before a share is written to a card. That is why this proposal does not move the
check.

## Alternatives

| Option | For | Against |
| --- | --- | --- |
| Move the check to Tier 1 only | Tier 0 depends on nothing | The people the rule constrains are the only ones who enforce it |
| Keep it in Tier 0 only | No change | Both problems above stay |
| Missing exports only warn | No new flag | A forgotten export passes, and warnings are easy to miss |

## Left out

- `trust-ops` does not pin `custodians.json` by hash. Its hash is in the
  `ceremony init` audit header.
- `lib.mkInventory` does not check for an overlap: that would be a second
  implementation of the comparison, in Nix.
