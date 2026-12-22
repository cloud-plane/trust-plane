# The dev lab as learning material

The learner is the operator of the perimeter: what to type, what to see, what to
do when it fails. The lab rehearses every procedure but hid most commands, gave
no checkpoints and only showed the happy path.

## Changes

- The lab page is a folder, `docs/development/lab/`, followed in order: build the
  nodes, Tier 0, initialise the cluster, day 2, drills. One path, not a
  reference page plus a walkthrough.
- Each step has its purpose, the script command and the same work by hand, both
  on the same files under the state directory.
- The index has the trust chain and a table of every secret.
- `lab/env.sh` holds the shell shortcuts the pages share.
- The lab script prints each command that changes something, with its host.
- `ceremony` is split into `roster` (Tier 1) and `tier0`.

## Not by hand

Creating the virtual machines and writing operator keys into the simulated
repository only build the lab. No automated test runs the pages; re-run their
commands when a phase changes.
