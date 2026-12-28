---
title: "Development: Lab Drills"
linkTitle: "Drills"
weight: 5
---

Break the lab and repair it without `destroy`. Start with `. lab/env.sh` and
`ssh-add`. Ceremony drills are on the [Tier 0 page](tier0.md#break-it).

## One node down

Pull the power, then look:

```bash
virsh -c qemu:///system destroy trust-lab-node-03   # power off; the disk stays
login alice | trust_ops cluster status; echo "exit $?"
```

Expected: exit 2, `autopilot: unhealthy, tolerates 0 failure(s)`,
`PROBLEM trust-node-03: cannot be read: ...` and
`PROBLEM autopilot reports the cluster unhealthy`. The node is still listed as a
`voter`: nobody removed it. The cluster still answers, as two of three are a
quorum.

Repair with `virsh -c qemu:///system start trust-lab-node-03`, then
[unseal it](tier1-day2.md#unseal-after-a-restart).

## Two nodes down

```bash
virsh -c qemu:///system destroy trust-lab-node-02
virsh -c qemu:///system destroy trust-lab-node-03
login alice | trust_ops cluster status; echo "exit $?"
```

Expected: `bao login failed: openbao returned ...`, then
`cluster status failed: no token on stdin`, exit 1. The login fails with 500
`local node not active but active cluster node not found`, or with 307 while the
remaining node still points at the old leader: one node of three cannot commit
anything, so nothing that needs a new token works, `alice`'s included.
`trust_ops node seal-status` still answers, `sealed=false`: unsealed is not the
same as usable.

Repair: start both, unseal both. Nothing else is needed; no data is lost.

## One operator short

Restart one OpenBao, submit one share and stop:

```bash
on trust-node-03 sudo systemctl restart openbao
share alice | trust_ops unseal submit --node trust-node-03 --actor alice
trust_ops node seal-status --node trust-node-03
```

The node stays `sealed=true progress=1/2`, however long you wait. No single
person can open it. `share carol` works as well as `share bob`.

## The TPM refuses the disk

Do [Secure Boot key rotation](tier1-day2.md#secure-boot-key-rotation): the
prompt after the reboot is the drill.

## The firmware refuses to boot

What a rotation with unsigned boot files leads to. The console shows
`Access Denied -- rejected probably by Secure Boot` and no passphrase prompt. The
disk is fine, and so is the signing key on it. Empty the firmware's keys (a
server's firmware setup; here, fresh firmware variables), boot, sign and enrol
again:

```bash
virsh -c qemu:///system destroy trust-lab-node-03
virsh -c qemu:///system start trust-lab-node-03 --reset-nvram --console
```

Type the recovery passphrase. Then on the node, the signing and verify commands
of the rotation, and:

```bash
sudo sbctl enroll-keys --yes-this-might-brick-my-machine
sudo systemctl reboot
```

Type the passphrase once more, then continue the rotation from
`sudo trust-disk enroll`.
