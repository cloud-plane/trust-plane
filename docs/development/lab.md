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
encrypted roots that the TPM unlocks, a Tier 1 roster, a Tier 0 root and
transport CA, and an initialised, unsealed three-voter OpenBao cluster with two
audit devices and its intermediates, an etcd and Patroni cluster, and a SPIRE
server on each node. OpenBao is changed through certificate logins; its root
token is revoked.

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

### Deploy a change

| Lab                    | Production          |
| ---------------------- | ------------------- |
| `lab/trust-lab deploy` | `colmena apply`, from CI. |

Builds each node from the working tree and switches it. Use it after changing a
module, instead of installing again. Units that cannot run yet are reported and
tolerated. A switch never restarts OpenBao, because a restart reseals it;
`deploy` says which nodes still run the old configuration. Restart those one at a
time, followers first, and unseal each before the next:

```bash
lab/trust-lab ssh trust-node-03 sudo systemctl restart openbao
lab/trust-lab unseal trust-node-03
```

### Ceremony

| Lab                      | Production                                                      |
| ------------------------ | --------------------------------------------------------------- |
| `lab/trust-lab ceremony` | [Tier 0 ceremony](root-ca-ceremony.md) on the air-gapped host. |

Makes, in the order production needs:

1. OpenPGP keys of the Tier 1 operators `alice`, `bob` and `carol`, and the
   roster from them (`lib.mkInventory`, unseal threshold 2) in
   `state/site/roster/`.
2. The operator export of that roster into the ceremony directory
   `state/ceremony/`.
3. Five Tier 0 custodians with software cards and `tier0.json` (3 of 5).
4. The root CA, the `dev` transport CA and the root's signature on it, then
   `verify` on the directory.
5. The roster again, now pinning the root.

`--yubikey` takes `alice`'s key from the plugged-in card instead. It only reads
the card; the public key must already be in your GnuPG keyring. `gpg` must be
able to open the card: with `pcscd` running that usually means `disable-ccid` in
`~/.gnupg/scdaemon.conf`. This path has not been run.

The lab uses the dev build of `trust-ops-tier0` (software cards, `--degraded`,
env `dev`). Production uses the shipped binary with each custodian's YubiKey, and
the Tier 0 and Tier 1 people are different people in both.

### Transport certificates

| Lab                 | Production                                                                  |
| ------------------- | --------------------------------------------------------------------------- |
| `lab/trust-lab tls` | [`trust-tls`](consuming.md#transport-certificates) on each node, a ceremony in between. |

On each node: installs the root, makes the two keys, has the transport CA sign
the two requests and installs the certificates. It then starts OpenBao and reads
its seal status from the lab host with `trust-ops`, which accepts only the pinned
root.

### Initialise

| Lab                  | Production                                                        |
| -------------------- | ----------------------------------------------------------------- |
| `lab/trust-lab init` | [`trust-ops ceremony init`](tier1-cli.md#ceremony-init), once. |

Initialises `trust-node-01` with one share per operator, threshold 2. The shares
and the root token are in `state/init/`, encrypted to the operators; the root
token is `bob`'s. A node that is already initialised is left alone.

In production, hand each operator their file and have them decrypt it before
going on. The Tier 1 profile declares two file audit devices
(`trust.openbaoRoot.auditDevices`, design 7.7). A site that wants other sinks
sets them before this step: changing them later means restarting every node.

### Unseal

| Lab                    | Production                                             |
| ---------------------- | ------------------------------------------------------ |
| `lab/trust-lab unseal` | [Operator unseal](operator-unseal.md), node by node. |

Unseals the bootstrap node, then the followers, with the shares of `alice` and
`bob` (`--operators` picks another two), shows
[`trust-ops cluster status`](tier1-cli.md#cluster-status), and checks that the
cluster has three voters and two audit devices. A follower stays sealed for some seconds after the
last share, until it has joined.

Run it again after any reboot or OpenBao restart, for the nodes affected:

```bash
lab/trust-lab ssh trust-node-02 sudo systemctl reboot
lab/trust-lab unseal trust-node-02
```

### Configure

| Lab                       | Production                                                                             |
| ------------------------- | -------------------------------------------------------------------------------------- |
| `lab/trust-lab configure` | [What the node services need](openbao-bootstrap.md#what-the-node-services-need). |

Renders the [declared configuration](openbao-bootstrap.md#the-declared-configuration)
into the site, then runs
[`trust-ops bao`](openbao-bootstrap.md#what-the-node-services-need), printing each
command: `apply`, the `pki-infra` and `pki-spire` intermediates signed by the
offline root, and `verify`. Then it lets each node fetch its
certificates, creates the SPIRE database on the Patroni leader and waits for the
three SPIRE servers. It can be run again.

Last, it [retires the root token](openbao-bootstrap.md#retiring-the-root-token):
it applies with it, proves the `ci` login, revokes it and tries `emergency`
once. Later phases log in as `ci` to write and as `alice` otherwise. The three
keys are software keys in `state/identities`.

### Verify

```bash
lab/trust-lab verify
```

Checks each node (unsealed, Secure Boot, TPM unlock, certificates, sealed keys,
SPIRE, failed units) and the clusters (Raft voters, audit devices, Patroni
replicas), and fails if any check does. The Raft and audit checks are
[`trust-ops cluster status`](tier1-cli.md#cluster-status) as `alice`.

## Operations

Run these against a configured lab. The procedures for production are in
[Node operations](node-operations.md).

| Lab                             | Production                                                              |
| ------------------------------- | ----------------------------------------------------------------------- |
| `lab/trust-lab reboot [NODE…]`  | [Reboot and upgrade](node-operations.md#reboot-and-upgrade) (`deploy` first to upgrade). |
| `lab/trust-lab renew [NODE…]`   | [Certificate renewal](node-operations.md#certificate-renewal).           |
| `lab/trust-lab rotate-sb [NODE…]` | [Secure Boot key rotation](node-operations.md#secure-boot-key-rotation). |
| `lab/trust-lab replace <NODE>`  | [Replacing a node](node-operations.md#replacing-a-node).                 |

`rotate-sb` also rehearses the boot with the recovery passphrase. `reboot`,
`renew` and `rotate-sb` take one node at a time and wait until the cluster can
lose another. `replace` destroys that VM with its disk and TPM and builds it
again; if it was the node the others join, another takes that role until
`destroy`. All four take `--operators`.

## Working with the lab

```bash
lab/trust-lab status
ssh-add ~/trust-lab/state/admin_sk        # or admin; sudo uses the agent
lab/trust-lab ssh trust-node-01
virsh -c qemu:///system console trust-lab-node-01
lab/trust-lab destroy                     # machines, reservations and state
```

To run the operator tools by hand, after `configure`, from the repository:

```bash
nix build .#trust-ops -o result-trust-ops
alias trust-ops=$PWD/result-trust-ops/bin/trust-ops
export TRUST_OPS_SITE_DIR=~/trust-lab/state/site/roster
export TRUST_OPS_NODE=trust-node-01

login() {  # alice, ci or emergency
  trust-ops bao login --as "$1" \
    --client-cert ~/trust-lab/state/identities/"$1".pem \
    --client-key ~/trust-lab/state/identities/"$1".key
}

login alice | trust-ops cluster status
login alice | trust-ops bao verify
```

`ci` can change the configuration, as `lab/trust-lab configure` does.

## How it differs from production

- The libvirt host is the bastion, the CI runner, the ceremony host and every
  operator's laptop.
- The people are key pairs in `state/people`; Tier 0 cards are directories.
- Manual unseal (`trust.tpmUnseal.enable = false`); the TPM path needs a
  single-share mode that `trust-ops` does not have yet.
- Node names resolve through `/etc/hosts`.
- The TPM is emulated, and the hypervisor can read everything.
- Secure Boot keys are enrolled without the Microsoft certificates.
- The identity keys are files. Transit keys, quotas and `bao-admin-*` roles of
  design 4.5 step 7 are not set up.
