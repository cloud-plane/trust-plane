# trust-ops-tier0: manifest split and offline binary skeleton

Status: implemented (sub-project 1); amended during implementation, see
"Changes made while implementing". Date: 2026-12-18. Extends design 12.1, 12.2, 12.5 and
12.6 (`docs/design/operator-tooling.md`).

## Goal

Start the offline `trust-ops-tier0` binary and separate Tier 0 custody data from
the per-site Tier 1 manifest. This is sub-project 1 of three:

1. **This spec:** the manifest split, Tier 0 types and validation, the Tier 1
   operator export, the `trust-ops-tier0` skeleton (`roster validate`,
   environment check, `--degraded`, audit header).
2. Later: `ca init` and `ca sign` over a software card (`simulate` feature).
3. Later: the PC/SC card crate and `card write|read|attest` (needs hardware
   spikes A17-A20 and A23).

## Problem

`Manifest` in `core::roster` mixes Tier 1 data (operators, nodes, API CA) and
Tier 0 data (`tier0.cas`). That is wrong for four reasons:

- **Scope.** Downstream manifests are per env and site
  (`envs/<env>/sites/<site>/`). The Tier 0 CAs are not: there is one global root,
  and the transport and optional admin CAs are per env. Per-site Tier 0 data
  would duplicate the custodians and drift.
- **Attack surface.** The offline binary that handles CA keys would parse node
  URLs and operator PEMs it never uses.
- **Provenance.** The air-gapped host loads the manifest from removable media.
  A changed holder list or threshold changes who can reconstruct a CA key, so
  the document needs its own hash pin.
- **Cross-check.** The disjointness rule (design 12.5) needs both tiers, so the
  split must keep it enforceable.

## Design

### Documents

**`tier0.json`** (global, public data only), parsed with `deny_unknown_fields`:

```json
{
  "root_of_trust": "example",
  "custodians": [
    { "name": "carol", "fingerprint": "...", "public_key_armor": "...",
      "card_serial": "..." }
  ],
  "root": { "threshold": 5, "passphrase_layer": false,
            "holders": [ { "name": "carol" } ] },
  "envs": {
    "prod": {
      "transport": { "threshold": 3, "passphrase_layer": true,
                     "holders": [ { "name": "carol" } ] },
      "admin":     { "threshold": 3, "passphrase_layer": true, "holders": [] }
    },
    "stage": { "transport": { "threshold": 3, "holders": [] } }
  },
  "overlap_exceptions": [ { "name": "dave", "reason": "..." } ]
}
```

- `custodians` is a pool. Each person is defined once and CA records reference
  them by name, so the same people can hold the root and several env CAs, each
  with its own holder subset, threshold and passphrase flag. The PIV object is
  per holder reference, not per custodian: one card carries one object per CA
  share.
- `envs.<env>.transport` is required. `envs.<env>.admin` is optional (design
  12.10). The env keys are `prod`, `stage`, `dev`.
- `card_policy` (`{touch: "off"|"on"|"fixed", min_pin_retries: 1..3}`) sits on
  the `root` record and on each `envs.<env>` (shared by that env's transport
  and admin CAs). It states the minimum settings of the holders' cards: the
  touch flag of the OpenPGP decryption key, and how many PIN tries must be
  left. The root and `prod` must declare one with touch `on` or `fixed`
  (`E_CARD_POLICY`); `dev` and `stage` default to touch `off`, one retry. A
  card that reports more touch than required passes; `cached` modes count as
  `off`. There is no PIN switch, because the OpenPGP applet always asks for the
  PIN to decrypt.
- `degraded` is **not** a field of the document: it is a CLI flag only.

**Tier 1 manifest** (per env and site) loses `tier0`. Everything else stays.
`Manifest.tier0` and `OverlapException` placement change as follows: the
exceptions move to `tier0.json`, because only the Tier 0 side decides who may
hold both tiers.

**`tier1-operators.json`** is the cross-check export, one per site:

```json
{ "version": 1, "env": "prod", "site": "dus",
  "operators": [ { "name": "alice", "fingerprint": "...", "card_serial": "..." } ] }
```

`trust-ops roster export-operators --manifest <m> --out <f>` writes it from a
validated Tier 1 manifest. It carries no keys, certificates or URLs.

### Validation

Reused from today's `validate_tier0`: fingerprint shape and uniqueness, PIV
object range, threshold at least 3, threshold at most the holder count, root
threshold not below any sub-CA's, the surviving-cards warning.

New rules:

| Code | Level | Rule |
| --- | --- | --- |
| `E_UNKNOWN_HOLDER` | error | A CA record names a holder absent from `custodians`. |
| `E_DUP_CUSTODIAN` | error | A custodian name, fingerprint or card serial appears twice in the pool. |
| `E_DUP_HOLDER` | error | A holder is listed twice in one CA record. |
| `W_UNUSED_CUSTODIAN` | warning | A custodian belongs to no CA record. |
| `E_ENV_TRANSPORT` | error | An env entry has no `transport` CA. |
| `E_ENV_SET` | error | The document defines no env. |
| `E_CARD_POLICY` | error | The root or `prod` has no `card_policy`, or one with touch `off`; `min_pin_retries` is outside 1..3; or a transport or admin record carries its own `card_policy` (it belongs on the env). |
| `E_OVERLAP` | error | A custodian's name also appears in any Tier 1 export, with no matching `overlap_exceptions` entry. |
| `E_OVERLAP_KEY`, `E_OVERLAP_CARD` | error | A fingerprint or card serial is shared between the tiers, exception or not. |
| `W_OVERLAP_EXCEPTION` | warning | An excepted name overlap exists (audited; two cards required). |
| `W_EXCEPTION_UNUSED` | warning | An exception matches nobody in both sets. |
| `E_EXCEPTION_REASON` | error | An exception has no reason. |

The pieces live in `core` as `roster::tier1`, `roster::tier0` and
`roster::cross`. `validate()` becomes one function per document, and
`cross::check(&Tier0, &[Tier1Export])` does the disjointness check.

### Trust and provenance

- `trust-ops-tier0 roster validate --manifest tier0.json --env <env>
  --tier1-operators <file>... --manifest-sha256 <hex>`.
- Outside `--degraded`, the tool refuses to start without `--manifest-sha256`,
  without at least one `--tier1-operators` file, and when the manifest hash
  differs. The operators compare the printed hash with the signed commit.
- Only the selected env's CAs and the root are used. Other envs are still
  validated (a broken `stage` entry fails a `prod` run) so one document is
  always judged as a whole.
- The audit header records: tool version, the sha256 of `tier0.json` and of
  every export file, the selected env, the environment-check result and
  `DEGRADED`.

### Host environment check

A `HostProbe` trait (real Linux implementation plus a fake for tests) checks:
no network interface up except loopback, no active swap, core dumps disabled
(`RLIMIT_CORE` is 0), and ptrace restricted. Any failure refuses to start unless
`--degraded`. `--degraded` is refused when the selected env is `prod`, stamps
`DEGRADED` in the audit header and prints it in the transcript. The ceremony ISO
hash check is **out of scope** here: the header records `iso: unchecked` and
the ROADMAP tracks it.

### Code layout

- New crate `crates/tier0` (binary `trust-ops-tier0`), depending on `core` only,
  with no HTTP, TLS or SSH dependency. A CI assertion (`cargo tree` check in the
  Nix check) keeps that true.
- Commands in `commands/<group>/<command>.rs` as in the Tier 1 CLI: `roster
  validate`, plus an `env check` command for the probe alone.
- `crates/cli` gains `roster export-operators`.
- `core::audit` takes the header fields above as `Detail` entries and gains one
  action value, `roster_validate`, for the verdict.
- Breaking change: removing `Manifest.tier0` touches the unit tests, the e2e
  manifest in `tests/trust-ops-e2e.nix` and docs 12.2 and 12.5.

## Testing

- **Unit:** each new rule, in both directions. Cross-overlap by name, by
  fingerprint and by card serial. An exception with a shared card is rejected.
  The hash pin matches and mismatches. The probe passes and fails per check
  through the fake. `--degraded` is refused in prod.
- **Rust functional tests:** `crates/tier0/tests/cli.rs` runs the built binary
  on generated documents (valid, unknown holder, overlap, bad pin, missing
  options) and asserts exit codes, messages, the audit file and its modes;
  `crates/cli/tests/roster.rs` covers the Tier 1 side and the export. They run
  with `cargo test` and in the package builds.
- **Nix check `trust-ops-tier0-offline`:** the one packaging assertion, that the
  offline crate's dependency closure has no network crate.
- **Existing checks:** `trust-ops-e2e` is adapted to the split manifest and
  stays green.
- **Docs:** `docs-lint` section citations, ROADMAP status for the new check.

## Changes made while implementing

- `piv_object` moved from the custodian to the CA holder reference (one card,
  one object per CA share), and then became optional: the object is derived
  from the CA (see the tier0-ca spec), and the field only overrides it.
- The overlap codes keep their existing names (`E_OVERLAP*`,
  `W_OVERLAP_EXCEPTION`) instead of the `E_CROSS_OVERLAP` / `W_OVERLAP` names
  proposed above, and `E_ENV_SET` was added.
- The action `roster_validate` was added to the closed audit enum, and each
  input file is recorded as a `file_transfer` entry.
- The behavioural checks are Rust functional tests, not a Nix script; the Nix
  check is only `trust-ops-tier0-offline`, and `trust-ops-tier0` is the package.
  The Tier 0 package is separate (`crate` argument of `pkgs/trust-ops`), so the
  ceremony ISO can carry it without the online binary. The dependency-closure
  assertion reads `Cargo.lock` instead of running `cargo tree`.
- `trust-ops roster validate` stays positional while `export-operators` takes
  `--manifest` and `--out`; unifying them is left for the Tier 1 CLI cleanup.

## Out of scope

`ca init`, `ca sign`, any card code, the simulator, PIV signing, the
`tier0/roster.nix` downstream source format, `mkTier0Manifest` in the flake
library, the ISO hash check and the audit push.

## Open items

- Whether `tier1-operators.json` should be signed. For now the hash goes into
  the audit header and the operators read it aloud, like the manifest.
- The downstream `tier0/roster.nix` format and its derivation are decided when
  that repo adopts the split.
