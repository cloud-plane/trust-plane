---
title: "Development: Lab, ceremony machine"
linkTitle: "Ceremony machine"
weight: 2
---

The [Tier 0 rehearsal](tier0.md) uses the dev build and `--degraded`, with
virtual cards in the host's reader. This page does the same ceremony the way production
does: an offline machine that passes the tool's host check, the shipped
`trust-ops-tier0`, cards in a reader, a management key and a PIN typed at the
prompts, and custodians taking turns at one reader.

The cards are [virtual](../testing.md): the applets of a Nitrokey, not of a
YubiKey, with their keys in files on the machine's disk. Never use this machine
or its cards for a real CA.

## Start it

Operator, from the repository root:

```bash
repo=$PWD
mkdir -p ~/trust-lab && cd ~/trust-lab
nix build "$repo#lab-ceremony" -o result-ceremony
result-ceremony/bin/run-ceremony-vm
```

The terminal becomes the machine's console, logged in as `officer`. It has no
network card. Its disk, with the cards on it, is `ceremony.qcow2` in the
directory you start it from. Leave with `poweroff`; killing QEMU can lose a
card.

Run `tmux`, then split the window with `Ctrl-b "` (`Ctrl-b o` switches). One
pane is the ceremony, the other is the hand that works the reader:

```bash
card insert 2     # takes out whatever card is in
card remove
card status
```

## Custodians

Once per disk. Each of the four custodians generates a key on their card with
touch on for decryption, replaces the factory management key, and hands over the
public key:

```bash
lab-custodians ~/t0/custodians
lab-manifest ~/t0/custodians ~/t0/ceremony
C=$HOME/t0/ceremony
pin=$(sha256sum $C/tier0.json | cut -d' ' -f1)
jq 'del(.custodians[].public_key_armor)' $C/tier0.json
```

One thing differs from a manifest for YubiKeys: `card_serial` is the number the
tool reads from the card, here 3237998081 to 3237998085. The share objects are
the derived ones on both ([share custody](../../design/tier0/custody.md)).

The management key on all four is `5a` 32 times, the PIN is `123456`:

```bash
printf '5a%.0s' {1..32}; echo
```

## The ceremony

First pane. No `--degraded`: the shipped tool has no way round the host check.

```bash
trust-ops-tier0 env check --env dev
trust-ops-tier0 ca init --ca root \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer
```

The tool lists the holders whose card it still needs and takes any of them, so
the order is yours. Answer in the second pane: `card insert 1` for holder `t0-1`
(card 3237998081), and `card remove` when it asks you to take the card out. It
prompts for the management key of each card it writes to, naming its holder.

Then the transport CA, its ticket and the signature:

```bash
trust-ops-tier0 ca init --ca transport --env dev --site lab \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer

csr=$C/ca/dev-lab-transport/ca.csr.pem
jq -n --arg h $(sha256sum $csr | cut -d' ' -f1) '{
  id: "transport-ca", ca: "root", env: "dev", csr_sha256: $h, profile: "sub-ca",
  subject_cn: "trust-lab dev-lab-transport CA", san: [], ttl_days: 365, for_ca: "dev-lab-transport"
}' > ~/t0/transport-ca.json

card remove
trust-ops-tier0 verify --ceremony-dir $C --manifest-sha256 $pin
head=... # the hex of `audit head`, the last line

trust-ops-tier0 ca sign --ca root --csr $csr --ticket ~/t0/transport-ca.json \
  --ceremony-dir $C --manifest-sha256 $pin --actor officer \
  --ticket-sha256 $(sha256sum ~/t0/transport-ca.json | cut -d' ' -f1) \
  --audit-head $head
```

In a real ceremony the ticket's hash is not computed on the spot: the
custodians bring the one they approved, and the witnesses bring the head they
recorded. If `ca sign` is refused, its run has moved the head: run `verify`
again. Signing needs any three of the four: insert any card it lists. Each asks for its
PIN, not the management key. A real card would also wait for a touch here; the
virtual one answers itself.

## Check

```bash
openssl verify -CAfile $C/ca/root/ca.crt.pem $C/ca/dev-lab-transport/ca.crt.pem
trust-ops-tier0 verify --ceremony-dir $C --manifest-sha256 $pin
```

`verify` ends with `audit head HEX`. A real ceremony records it beside the
manifest pin; `--audit-head HEX` then shows a last run cut off `audit/`.

`poweroff` and start the machine again: the cards still hold their keys and
shares. For a new ceremony remove `ceremony.qcow2`.

This root stays on this machine. The lab cluster's root is the one from the
[Tier 0 page](tier0.md).

The VM test `lab-ceremony` runs these steps on the same machine definition,
`lab/ceremony`.
