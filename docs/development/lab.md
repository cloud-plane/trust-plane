---
title: "Development: Dev Lab (three virtual nodes)"
linkTitle: "Dev lab"
weight: 9
---

`lab/trust-lab` creates three libvirt virtual machines and installs them the way
production nodes are installed, so the procedure can be rehearsed and tested by
hand. It plays the part of a downstream repository: `lab/site` is copied to the
state directory and builds against the working tree.

The lab currently ends with three nodes installed, under Secure Boot, with
encrypted roots that the TPM unlocks. The key ceremony, TLS material and OpenBao
initialisation are not automated yet, so the trust-plane services that need them
do not run.

## Requirements

- libvirt (`qemu:///system`) with a `default` network (`create` starts it if it
  is down), KVM, swtpm and
  the OVMF Secure Boot firmware (`/usr/share/OVMF`).
- Nix with flakes; about 12 GiB of free memory and 25 GiB of disk in `~`.
- Your user in the `libvirt` group.

`trust-lab` keeps disks in `~/trust-lab/vms` and keys, recovery passphrases and
the generated site in `~/trust-lab/state` (mode 0700). Set `TRUST_LAB_DIR` to
move both. libvirt must be able to traverse the parent directories.

It only touches domains and volumes named `trust-lab-*`, a storage pool of that
name, and three DHCP reservations (`192.168.122.11` to `.13`) that it adds to
the shared `default` network.

The recovery passphrases are throwaway values in plain files. Never reuse them.

## Phases

Run them in order. `install`, `secureboot` and `enroll` accept node names to
work on a subset. Git-track new files before a phase builds, or Nix will not see
them.

### Create the machines

| Lab                  | Production                                       |
| -------------------- | ------------------------------------------------ |
| `lab/trust-lab create` | Rack the servers and boot the NixOS installer. |

The firmware starts with an empty Secure Boot key store (setup mode). With a
YubiKey plugged in and a terminal, `create` makes a FIDO2 `ed25519-sk` key for
the admin account `alice` and asks you to touch it; otherwise, or with
`--no-fido`, it makes a software key. Automation always uses a separate software
key for the `deploy` account.

In production, clear the firmware key store to reach setup mode, and check the
firmware version and boot order first.

### Install

| Lab                     | Production                                       |
| ----------------------- | ------------------------------------------------ |
| `lab/trust-lab install` | [Installing a node](../consuming/) on each host. |

Partitions the disk, creates the LUKS2 root with a recovery passphrase, creates
the Secure Boot keys on that root and installs the system.

In production, generate a different recovery passphrase per node and put it in
escrow before going on: it is the only way in when the TPM refuses.

### Secure Boot

| Lab                        | Production                                  |
| -------------------------- | ------------------------------------------- |
| `lab/trust-lab secureboot` | `sbctl enroll-keys`, then reboot and check. |

Enrols the keys in the firmware, reboots and types the recovery passphrase on
the serial console.

In production, most server hardware has option ROMs signed by Microsoft. Enrol
with `sbctl enroll-keys --microsoft` unless you know it has none: enrolling only
your own keys can leave such a machine unable to initialise its hardware. The
virtual machines have none.

### Enrol the disk in the TPM

| Lab                    | Production                                  |
| ---------------------- | ------------------------------------------- |
| `lab/trust-lab enroll` | `sudo trust-disk enroll` on each node, then reboot. |

Adds the TPM slot, reboots, and fails unless the node comes back unattended.

In production, watch one unattended reboot of each node before relying on it.

## Working with the lab

```bash
lab/trust-lab status
ssh-add ~/trust-lab/state/admin_sk        # or admin; sudo uses the agent
lab/trust-lab ssh trust-node-01
virsh -c qemu:///system console trust-lab-node-01
lab/trust-lab destroy                     # machines, reservations and state
```

## How it differs from production

- The libvirt host is both the bastion and the CI runner.
- Manual unseal (`trust.tpmUnseal.enable = false`); the TPM path needs a
  single-share mode that `trust-ops` does not have yet.
- Node names resolve through `/etc/hosts`.
- The TPM is emulated, and the hypervisor can read everything.
- Secure Boot keys are enrolled without the Microsoft certificates.
