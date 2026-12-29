---
title: "Development: Node Operations"
linkTitle: "Node operations"
weight: 12
---

Rebooting, renewing certificates, rotating Secure Boot keys and replacing a node
of a running cluster, for a site on the manual unseal model
(`trust.tpmUnseal.enable = false`). The [lab](lab/index.md) rehearses each with
one command.

## One node at a time

[`trust-ops cluster status`](tier1-cli.md#cluster-status) says whether OpenBao
can lose a node: run it before each step.

Three nodes survive the loss of one. Before touching a node, and again before
touching the next, check that all three are back:

```sh
bao operator raft autopilot state          # Healthy: true
etcdctl endpoint health --cluster          # three, with the node's TLS files
sudo patronictl list                       # a leader, two streaming replicas
sudo spire-server healthcheck -socketPath <socket>
```

## Reboot and upgrade

An upgrade is a deployment followed by a rolling reboot (or, when only OpenBao
changed, `systemctl restart openbao`). For each node:

1. `systemctl reboot`. The disk opens with the TPM, the node certificate keys
   are unsealed from it, etcd, Patroni and SPIRE start on their own.
2. OpenBao comes up sealed: [unseal it](operator-unseal.md).
3. Wait for the cluster, then take the next node.

A switch leaves the running OpenBao alone, so a new OpenBao configuration only
applies after this.

## Certificate renewal

Node certificates (etcd, PostgreSQL, SPIRE's database client) renew by
themselves. To force it, as before a planned OpenBao outage:

```sh
sudo env TRUST_CERT_RENEW_PERCENT=100 trust-node-certs renew
```

Transport certificates do not. Yearly, for each node:

1. `sudo trust-tls csr server` and `sudo trust-tls csr client`; the keys stay.
2. Have the transport CA sign both ([Tier 0](../design/tier0/cli.md)).
3. `sudo trust-tls install server` and `sudo trust-tls install client`.
4. `sudo systemctl restart openbao`, unseal, then
   `sudo systemctl restart spire-server`.

## Secure Boot key rotation

New keys change PCR 7, so the TPM then refuses both the disk and the sealed node
certificate keys. Have console access and the node's recovery passphrase ready
before starting. One node at a time, as root:

1. Replace the keys in the firmware and on disk. The old keys sign the change,
   so the firmware does not need to be in setup mode. A copy of them lands in
   `/var/tmp/sbctl`.

   ```sh
   sbctl rotate-keys
   ```

2. Sign the boot files with the new keys. `rotate-keys` only re-signs files in
   `sbctl`'s own database, which holds none of them: **a node rebooted without
   this step does not boot.** The kernel and initrd under `EFI/nixos` stay
   unsigned, their hashes are in the signed image.

   ```sh
   for f in /boot/EFI/BOOT/BOOTX64.EFI /boot/EFI/systemd/systemd-bootx64.efi \
     /boot/EFI/Linux/*.efi; do sbctl sign "$f"; done
   sbctl verify
   ```

3. Replace the key files on the boot partition. `systemd-boot` enrols them into
   firmware that is reset to setup mode; with the old ones there, that node
   would no longer boot.

   ```sh
   cd "$(mktemp -d)" && sbctl enroll-keys --export auth --microsoft &&
     install -D -t /boot/loader/keys/auto PK.auth KEK.auth db.auth
   ```

   Name the vendor keys the node is configured with
   (`boot.lanzaboote.autoEnrollKeys`): leave out `--microsoft` if
   `includeMicrosoftKeys` is off (and add
   `--yes-this-might-brick-my-machine`), and add `--firmware-builtin` if
   `includeFirmwareBuiltinKeys` is on.

4. Reboot and type the recovery passphrase on the console.
5. `trust-disk enroll`, then reboot again: the disk opens unattended. Remove
   `/var/tmp/sbctl`, which holds the old private keys.
6. [Unseal](operator-unseal.md). The node certificates come from OpenBao, so
   this goes first.
7. Get new certificates and start what was waiting for them:

   ```sh
   systemctl reset-failed trust-certs-restore trust-certs-renew
   systemctl start trust-certs-renew
   systemctl restart trust-certs-restore
   systemctl reset-failed etcd patroni spire-server
   systemctl restart etcd patroni spire-server
   ```

## Opening a node's disk

`trust.diskLayout` puts two partitions on the disk: an ESP with partition label
`ESP`, and a LUKS2 volume with partition label `trust-root`, which holds the
ext4 root. The TPM unlocks it for the installed boot chain only. From anywhere
else, such as the NixOS installer, the recovery passphrase does:

```bash
cryptsetup open /dev/disk/by-partlabel/trust-root cryptroot   # asks for the passphrase
mount /dev/mapper/cryptroot /mnt
mount -o umask=077 /dev/disk/by-partlabel/ESP /mnt/boot
nixos-enter --root /mnt          # a shell in the installed system
# when done
umount -R /mnt
cryptsetup close cryptroot
```

`cryptsetup luksDump /dev/disk/by-partlabel/trust-root` lists the key slots: the
passphrase, and the TPM once `trust-disk enroll` has run. Without the passphrase
and without the TPM the data is lost: replace the node.

## Replacing a node

For a node whose hardware is lost. The other two must be unsealed.

1. If the lost node is the one the others join (`bootstrapNode`, the first by
   name unless set), set `bootstrapNode` to a surviving node in the site flake.
   A node built with no peers boots ready to be initialised as a second cluster
   instead of joining. The survivors need no restart.
2. Remove the old member from both clusters, on a survivor. The `bao` command
   needs the token of an admin declared as `operator`, from
   `trust-ops bao login`
   ([certificate logins](openbao-bootstrap.md#retiring-the-root-token)):

   ```sh
   bao operator raft remove-peer <node>
   etcdctl member list                     # with the node's TLS files
   etcdctl member remove <id>
   ```

3. Install the replacement as [a new node](consuming.md) with the same name and
   address: Secure Boot keys, TPM enrolment, transport certificates.
4. Unseal it. It joins Raft and receives the data.
5. Add it to etcd on a survivor, and tell the new node to join rather than
   bootstrap. The drop-in is only needed until etcd has its data:

   ```sh
   etcdctl member add <node> --peer-urls=https://<node>:2380
   # on the new node
   sudo mkdir -p /run/systemd/system/etcd.service.d
   printf '[Service]\nEnvironment=ETCD_INITIAL_CLUSTER_STATE=existing\n' |
     sudo tee /run/systemd/system/etcd.service.d/join.conf
   sudo systemctl daemon-reload
   ```

6. `sudo systemctl start trust-certs-renew etcd patroni`. Patroni copies the
   database from the leader. Restart `spire-server`.

The lost node's certificates are not revoked: its transport client certificate
logs in as that node until it expires, within a year. Its keys were on the
encrypted disk. If the machine may be in someone else's hands, replace it under
a new name, or re-issue the transport CA.
