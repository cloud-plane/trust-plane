---
title: "Development: Lab, Tier 1 Build"
linkTitle: "Tier 1: build"
weight: 1
---

Three machines from nothing to an installed, locked-down system: encrypted root,
Secure Boot with your own keys, a disk that opens only for the known boot chain.
Production procedure: [installing a node](../consuming.md#installing-a-node).

Installing is one `nixos-anywhere` command. The two steps after it have two ways
that do the same work: one script command, or the commands typed by hand.
Git-track new files before building, or Nix will not see them.

## Create the machines

```bash
lab/trust-lab create
```

The firmware starts with an empty Secure Boot key store (setup mode). With a
YubiKey plugged in and a terminal, `create` makes a FIDO2 `ed25519-sk` key for
the admin account `alice` and asks you to touch it; otherwise, or with
`--no-fido`, a software key. It also writes one recovery passphrase per node,
and the simulated site repository in `state/site`.

Production: rack the servers, clear the firmware key store, check firmware
version and boot order, boot the NixOS installer.

Now set up the shell ([`. lab/env.sh`](index.md#by-hand-or-by-script)).

## One node by hand, the rest by script

The choice is per node and per step. The script commands of the three steps
below take node names, and without names they work on all three nodes. A good
first run does `trust-node-01` by hand through all three steps, then the other
two by script:

```bash
lab/trust-lab install    trust-node-02 trust-node-03
lab/trust-lab secureboot trust-node-02 trust-node-03
lab/trust-lab enroll     trust-node-02 trust-node-03
```

Name the nodes: without names, `install` and `secureboot` stop at a node that no
longer runs the installer. `lab/trust-lab status` shows which nodes still do.

The commands typed by hand below are written for `trust-node-01`. To repeat them
on another node, replace:

| In the text                 | `trust-node-02`          | `trust-node-03`          |
| --------------------------- | ------------------------ | ------------------------ |
| `trust-node-01`             | `trust-node-02`          | `trust-node-03`          |
| `192.168.122.11`            | `192.168.122.12`         | `192.168.122.13`         |
| `recovery.trust-node-01`    | `recovery.trust-node-02` | `recovery.trust-node-03` |
| `trust-lab-node-01` (virsh) | `trust-lab-node-02`      | `trust-lab-node-03`      |

The cluster needs all three nodes through all three steps before it is
[initialised](tier1-init.md).

## Install

**Purpose.** Put the system on a disk that is useless without the key, and make
the Secure Boot signing key on that disk, so it never exists outside it.

The command is the one production runs
([installing a node](../consuming.md#installing-a-node)). The node is still
running the installer. First the recovery passphrase, then `nixos-anywhere`:

```bash
n=trust-node-01
installer $n 'umask 077; cat > /run/recovery' < $state/recovery.$n

nixos-anywhere --phases disko,install -i $state/automation \
  --flake "$flake#$n" root@192.168.122.11
rm -f $state/known_hosts.$n    # the installed system has a new host key
```

The address is `.11`, `.12` or `.13` for nodes 01 to 03. `lab/trust-lab install`
runs the same for several nodes, and prints it.

In production generate one passphrase per node and put it in escrow first; it is
the only way in when the TPM refuses. `nixos-anywhere` does not check the host
key, so the passphrase goes over `ssh`, not through it.

### What the layout does

`nixos-anywhere` runs the script that `disko` generates from
`modules/disk-layout.nix`. These are the same steps by hand. Read them to
understand the disk; do not run them after the command above, as they destroy
it.

```bash
sgdisk --zap-all /dev/vda
sgdisk -n 1:0:+1G -t 1:ef00 -c 1:ESP -n 2:0:0 -t 2:8309 -c 2:trust-root /dev/vda
udevadm settle
mkfs.vfat -F 32 -n ESP /dev/disk/by-partlabel/ESP
cryptsetup luksFormat --type luks2 /dev/disk/by-partlabel/trust-root
cryptsetup open /dev/disk/by-partlabel/trust-root cryptroot
mkfs.ext4 -L nixos /dev/mapper/cryptroot
mount /dev/mapper/cryptroot /mnt
mkdir -p /mnt/boot && mount -o umask=077 /dev/disk/by-partlabel/ESP /mnt/boot
mkdir -p /mnt/var/lib/sbctl /var/lib/sbctl
mount --bind /mnt/var/lib/sbctl /var/lib/sbctl
sbctl create-keys
(cd "$(mktemp -d)" && sbctl enroll-keys --export auth --microsoft &&
  install -D -t /mnt/boot/loader/keys/auto PK.auth KEK.auth db.auth)
```

To get back into a disk that will not boot:
[opening a node's disk](../node-operations.md#opening-a-nodes-disk).

## Secure Boot

**One of two ways:** run `lab/trust-lab secureboot`, **or** type the commands
below.

**Purpose.** Tell the firmware to start only what your key signed.

There is nothing to enrol by hand. The install left the public keys on the boot
partition (`/boot/loader/keys/auto`), with Microsoft's. Firmware in setup mode
gets them from `systemd-boot` on the next boot, which then restarts.

Operator, in a second terminal, watch the console:

```bash
virsh -c qemu:///system console trust-lab-node-01
```

Installer (`installer trust-node-01` again):

```bash
reboot
```

The console shows the keys being enrolled, then stops at a passphrase prompt:
type the recovery passphrase. Check:

```bash
on trust-node-01 sudo bootctl status | grep 'Secure Boot'    # enabled
```

Production: the enrolment asks for no confirmation, so clear the firmware key
store before the install and check this line after the first boot. Keep
Microsoft's keys: most servers have option ROMs signed by them.

## Enrol the disk in the TPM

**One of two ways:** run `lab/trust-lab enroll`, **or** type the commands below.

**Purpose.** Let the node boot unattended, but only through this boot chain.

Node (`lab/trust-lab ssh trust-node-01`):

```bash
sudo trust-disk enroll     # asks for the recovery passphrase
sudo systemctl reboot
```

Watch the console: no passphrase prompt this time. Then:

```bash
on trust-node-01 findmnt -no SOURCE /          # /dev/mapper/cryptroot
on trust-node-01 sudo trust-disk status        # lists a tpm2 slot
```

Production: watch one unattended reboot of each node before relying on it.

Next: [Tier 0](tier0.md).
