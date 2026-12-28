---
title: "Development: Dev Lab (three virtual nodes)"
linkTitle: "Dev lab"
weight: 9
---

`lab/trust-lab` creates three libvirt virtual machines and installs them the way
production nodes are installed, so the procedures can be rehearsed by hand. It
plays the part of a downstream repository: `lab/site` is copied to the state
directory and builds against the working tree.

## Step by step

Follow the pages in order. To practise the offline ceremony alone, go straight
to [Tier 0](tier0.md#set-up); it needs no machines. Each step says what it is
for, what to type, what to see and what production does instead. To rehearse the
ceremony as production runs it, with the shipped tool and cards in a reader, use
the [ceremony machine](ceremony.md).

1. [Tier 1: build the nodes](tier1-build.md): machines, encrypted disk, Secure
   Boot, TPM.
2. [Tier 0: the offline root](tier0.md): operator roster, custodians, root and
   transport CA.
3. [Tier 1: initialise the cluster](tier1-init.md): node certificates, OpenBao
   init and unseal, configuration, services.
4. [Tier 1: day 2](tier1-day2.md): status, unseal, deploy, reboot, certificates,
   Secure Boot keys, node replacement.
5. [Drills](drills.md): break it and repair it.

## By hand or by script

Every step has a script command and, where the lab allows it, the same work by
hand. They are alternatives: do one of them, not both. Both use the same files
under `~/trust-lab/state`, so you can do one step by hand and the next by
script. The script prints each command that changes something with the host it
runs on.

Two steps are the script's alone, because they only build the lab: creating the
virtual machines and writing the operator keys into the simulated repository.

For the by-hand steps, from the repository root inside `nix develop`, once per
shell, after [the machines exist](tier1-build.md#create-the-machines):

```bash
. lab/env.sh
```

`sudo` on a node asks for no password: it asks the SSH agent for a signature.
`lab/trust-lab ssh` (and `on`) start an agent for the session that holds only
the admin key. With a FIDO2 key, touch it at login and again at each `sudo`;
nothing is printed while it waits.

`lab/env.sh` defines the few shortcuts the pages use: `trust_ops`, `on`,
`installer`, `login`, `share`, `roottoken`. The offline tool is not wrapped: you
type `trust-ops-tier0` with all its options. Read it once. Blocks are labelled
**operator** (your machine), **ceremony host** (air-gapped in production),
**installer** or **node**.

## The trust chain

```text
Tier 0 root CA (offline; key split 2 of 3 on custodians' cards)
├── transport CA (offline; only the node names and addresses)
│     └── each node's TLS certificates: how you know you talk to your OpenBao
└── pki-spire intermediate (in OpenBao) ── SPIRE's workload identities

OpenBao, self-signed, outside the root
├── pki-etcd ── certificates of etcd and Patroni
└── pki-db   ── certificates of PostgreSQL, its replication and SPIRE's database client

Tier 1 operators (2 of 3 unseal shares) ── open OpenBao after a restart
Secure Boot keys + TPM (per node)       ── open the disk, only for the known boot chain
```

Below the root everything can be re-issued. The two tiers are different people:
whoever runs the cluster cannot sign a CA, and custodians cannot open the
cluster.

## The secrets

| Secret                               | In the lab (`~/trust-lab/state/`) | In production                        | Who holds it         | If it is lost                                                             |
| ------------------------------------ | --------------------------------- | ------------------------------------ | -------------------- | ------------------------------------------------------------------------- |
| Root and transport CA key shares     | `cards/t0-*.card`                 | Custodians' YubiKeys, separate sites | 3 Tier 0 custodians  | Below 2: nothing new can be signed; a new root, pinned again everywhere.  |
| Unseal shares (wrapped)              | `init/<name>.pgp`                 | Each operator's own file             | 3 Tier 1 operators   | Below 2: OpenBao stays sealed after a restart and its data is unreadable. |
| Operator OpenPGP keys                | `cards/<name>.card`               | Operator's YubiKey                   | Each operator        | That operator's share.                                                    |
| Root token                           | `init/root-token.pgp`, revoked    | Revoked after day 0                  | nobody               | Nothing: a quorum of shares makes a new one.                              |
| `ci` identity (writes configuration) | `identities/ci.key`               | Not decided; guard as the root token | an operator, for now | Declare a new certificate, apply it as `emergency`.                       |
| `emergency` identity (break-glass)   | `identities/emergency.key`        | Sealed, offline                      | two-person custody   | Declare a new one, apply it as `ci`.                                      |
| Admin identity `alice` (reads, Raft) | `identities/alice.key`            | PIV 9a on the person's card          | that person          | Declare the new certificate.                                              |
| Disk recovery passphrase             | `recovery.<node>`                 | Escrow, one per node                 | the escrow           | A node whose TPM refuses cannot start: replace it.                        |
| Secure Boot keys                     | on the node's encrypted disk      | the same                             | the node             | Make new ones and enrol them.                                             |
| Node TLS keys                        | on the node                       | the same                             | the node             | New request, signed by the transport CA.                                  |
| SSH admin key                        | `admin`, or `admin_sk` (FIDO2)    | The admin's security key             | each admin           | Another admin replaces it in the site.                                    |

Everything in the lab is a throwaway software key in one directory. That is the
largest difference from production.

## Requirements

- libvirt (`qemu:///system`) with a `default` network (`create` starts it if it
  is down), KVM, swtpm and the OVMF Secure Boot firmware (`/usr/share/OVMF`).
- `vsmartcard-vpcd`, the virtual smartcard reader, with `pcscd` restarted.
- Nix with flakes; about 12 GiB of free memory and 25 GiB of disk in `~`.
- Your user in the `libvirt` group.

`trust-lab` keeps disks in `~/trust-lab/vms` and keys, recovery passphrases and
the generated site in `~/trust-lab/state` (mode 0700). Set `TRUST_LAB_DIR` to
move both. libvirt must be able to traverse the parent directories.

It only touches domains and volumes named `trust-lab-*`, a storage pool of that
name, and three DHCP reservations (`192.168.122.11` to `.13`) that it adds to
the shared `default` network.

The recovery passphrases are throwaway values in plain files. Never reuse them.

## Commands

```bash
lab/trust-lab status
lab/trust-lab ssh trust-node-01
virsh -c qemu:///system console trust-lab-node-01    # leave with Ctrl+]
lab/trust-lab verify
lab/trust-lab destroy                                # machines, reservations and state
```

`verify` checks each node (unsealed, Secure Boot, TPM unlock, certificates,
sealed keys, SPIRE, failed units) and the clusters (Raft voters, audit devices,
etcd, Patroni replicas), and fails if any check does.

## How it differs from production

- The libvirt host is the bastion, the CI runner, the ceremony host and every
  operator's laptop.
- The people are [virtual cards](tier0.md#cards), one file each.
- Manual unseal (`trust.tpmUnseal.enable = false`); the TPM path needs a
  single-share mode that `trust-ops` does not have yet.
- Node names resolve through `/etc/hosts`.
- The TPM is emulated, and the hypervisor can read everything.
- Secure Boot keys are enrolled without the Microsoft certificates.
- The identity keys are files. Transit keys, quotas and `bao-admin-*` roles of
  design 4.5 step 7 are not set up.
