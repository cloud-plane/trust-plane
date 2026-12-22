---
title: "Development: Lab, Tier 1 Build"
linkTitle: "Tier 1: build"
weight: 1
---

Three machines from nothing to an installed, locked-down system: encrypted root,
Secure Boot with your own keys, a disk that opens only for the known boot chain.
Production procedure: [installing a node](../consuming.md#installing-a-node).

The script commands take node names to work on a subset. By hand, do one node
through all steps, then the others. Git-track new files before building, or Nix
will not see them.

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

## Install

Script: `lab/trust-lab install`

**Purpose.** Put the system on a disk that is useless without the key, and make
the Secure Boot signing key on that disk, so it never exists outside it.

Installer (`installer trust-node-01`). Partition, encrypt, mount:

```bash
sgdisk --zap-all /dev/vda
sgdisk -n 1:0:+1G -t 1:ef00 -c 1:ESP -n 2:0:0 -t 2:8309 -c 2:trust-root /dev/vda
udevadm settle
mkfs.vfat -F 32 -n ESP /dev/disk/by-partlabel/ESP
cryptsetup luksFormat --type luks2 /dev/disk/by-partlabel/trust-root
```

It asks for `YES` and then the recovery passphrase: paste the content of
`~/trust-lab/state/recovery.trust-node-01`. In production generate one per node
and put it in escrow first; it is the only way in when the TPM refuses.

```bash
cryptsetup open /dev/disk/by-partlabel/trust-root cryptroot
mkfs.ext4 -L nixos /dev/mapper/cryptroot
mount /dev/mapper/cryptroot /mnt
mkdir -p /mnt/boot && mount -o umask=077 /dev/disk/by-partlabel/ESP /mnt/boot
mkdir -p /mnt/var/lib/sbctl /var/lib/sbctl
mount --bind /mnt/var/lib/sbctl /var/lib/sbctl
sbctl create-keys
```

Operator. Build the system and copy it onto the mounted disk:

```bash
n=trust-node-01
system=$(nix build --no-link --print-out-paths --no-write-lock-file \
  "$flake#nixosConfigurations.$n.config.system.build.toplevel")
NIX_SSHOPTS="-i $state/automation -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no" \
  nix copy --no-check-sigs --to "ssh://root@192.168.122.11?remote-store=local%3Froot%3D%2Fmnt" $system
installer $n nixos-install --root /mnt --system $system --no-root-passwd --no-channel-copy
rm -f $state/known_hosts.$n    # the installed system has a new host key
```

The address is `.11`, `.12` or `.13` for nodes 01 to 03.

## Secure Boot

Script: `lab/trust-lab secureboot`

**Purpose.** Tell the firmware to start only what your key signed.

Operator, in a second terminal, watch the console:

```bash
virsh -c qemu:///system console trust-lab-node-01
```

Installer:

```bash
sbctl enroll-keys --yes-this-might-brick-my-machine
reboot
```

The console stops at a passphrase prompt: type the recovery passphrase. Check:

```bash
on trust-node-01 sudo bootctl status | grep 'Secure Boot'    # enabled
```

The flag is safe because the virtual machines have no option ROMs. Most servers
do, signed by Microsoft: use `sbctl enroll-keys --microsoft`, or the machine may
be unable to initialise its hardware.

## Enrol the disk in the TPM

Script: `lab/trust-lab enroll`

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
