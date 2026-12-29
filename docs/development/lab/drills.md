---
title: "Development: Lab Drills"
linkTitle: "Drills"
weight: 5
---

Break the lab and repair it without `destroy`. Start with `. lab/env.sh`.
Ceremony drills are on the [Tier 0 page](tier0.md#break-it).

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

What boot files without a signature of the enrolled key lead to. To rehearse it,
change the keys with `sudo sbctl rotate-keys` alone, which signs none of them,
and reboot. The console shows
`Access Denied -- rejected probably by Secure Boot` and no passphrase prompt.
The disk is fine, and so is the signing key on it. Empty the firmware's keys (a
server's firmware setup; here, fresh firmware variables) and boot:

```bash
virsh -c qemu:///system destroy trust-lab-node-03
virsh -c qemu:///system start trust-lab-node-03 --reset-nvram --console
```

`systemd-boot` enrols the key files on the boot partition, which are still the
old ones, so the node boots. Type the recovery passphrase if asked. Then on the
node, `sudo trust-secureboot resign`: it signs the boot files and replaces the
key files. Empty the firmware's keys once more with the two `virsh` commands: it
takes the new keys. Type the passphrase, then continue the rotation from
`sudo trust-disk enroll`.
