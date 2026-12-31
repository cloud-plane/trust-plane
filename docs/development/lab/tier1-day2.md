---
title: "Development: Lab, Tier 1 Day 2"
linkTitle: "Tier 1: day 2"
weight: 4
---

What an operator does to a running cluster. Production procedures:
[node operations](../node-operations.md). Start each shell with `. lab/env.sh`.

## Check the cluster

**Purpose.** Know whether the cluster can lose a node. Run it before and after
anything that touches one.

```bash
login alice | trust_ops cluster status; echo "exit $?"
login alice | trust_ops bao verify      # is OpenBao's content still as declared
```

Expected: three rows with `sealed no`, one `leader`, all `voter`;
`autopilot: healthy, tolerates 1 failure(s)`; two audit devices; `exit 0`.

| Exit | Means                                       | Do                                              |
| ---- | ------------------------------------------- | ----------------------------------------------- |
| 0    | Healthy.                                    | Carry on.                                       |
| 2    | `PROBLEM` lines say what is wrong.          | Fix that before touching another node.          |
| 1    | It could not check (no leader, no network). | See [two nodes down](drills.md#two-nodes-down). |

## Unseal after a restart

**One of two ways:** run `lab/trust-lab unseal trust-node-03`, **or** type the
commands below.

**Purpose.** A restarted OpenBao holds its data but not the key to it. Two of
the three operators must each give their share
([why it is manual](../operator-unseal.md)).

```bash
on trust-node-03 sudo systemctl reboot
# after a minute:
trust_ops node seal-status --node trust-node-03
share alice | trust_ops unseal submit --node trust-node-03 --actor alice
share bob | trust_ops unseal submit --node trust-node-03 --actor bob
login alice | trust_ops cluster status
```

`seal-status` shows `sealed=true progress=0/2`; the second share answers
`accepted: unsealed`; within a minute the node is a `standby` `voter`. The disk
opened by itself during that boot, because the TPM knows the boot chain.

| You see                                   | Cause                                     | Do                                                      |
| ----------------------------------------- | ----------------------------------------- | ------------------------------------------------------- |
| No answer from the node                   | Still booting, or waiting at the disk.    | `virsh -c qemu:///system console trust-lab-node-03`     |
| `accepted: unsealed` at the first share   | The node was not sealed.                  | Check that the reboot or restart happened.              |
| `sudo: a password is required`            | A plain `ssh`, without the admin's agent. | `lab/trust-lab ssh` or `on`.                            |
| `progress` returns to `0/2`               | OpenBao restarted between shares.         | Submit both again.                                      |
| The same operator twice does not advance  | A share counts once.                      | Another operator.                                       |
| `sealed=false`, `cluster status` `absent` | It has not rejoined yet.                  | Wait, then look at `journalctl -u openbao` on the node. |

## Change the OpenBao configuration

**Purpose.** Add, change or remove what OpenBao holds. The site declares all of
it, and an operator applies the committed file: nodes do not apply it, and no
change is made by hand in OpenBao
([the declared configuration](../openbao-bootstrap.md#the-declared-configuration)).
The lab's site adds to the baseline in `$state/site/bao.nix`.

1. Edit, for example add a second policy to `$state/site/bao.nix`:

   ```nix
   policies.site-seal = ''
     path "sys/seal-status" { capabilities = ["read"] }
   '';
   ```

2. Render `bao.json`, read the difference and commit it:

   ```bash
   w=$(nix build --no-link --print-out-paths --no-write-lock-file "$flake#write-bao-config")
   $w/bin/write-bao-config $state/site/roster
   git -C $state/site diff -- roster/bao.json
   git -C $state/site add -A && git -C $state/site commit -m "bao: add site-seal"
   pin=$(git -C $state/site show HEAD:roster/bao.json | sha256sum | cut -d' ' -f1)
   ```

3. Compare, apply, compare again. `--config-sha256` refuses a file that is not
   the committed one:

   ```bash
   login alice | trust_ops bao verify --config-sha256 $pin   # exit 2: missing
   login ci | trust_ops bao apply --actor bob --config-sha256 $pin
   login alice | trust_ops bao verify --config-sha256 $pin   # exit 0
   ```

To remove something, delete it from `bao.nix` and repeat: `verify` reports it as
`unknown`, and `apply` deletes it only when named, here with
`--prune sys/policies/acl/site-seal`. Mounts, auth methods and audit devices are
not pruned. A node's OpenBao server settings (listeners, audit devices) are
NixOS configuration instead: [deploy](#deploy-a-change) them.

## Deploy a change

```bash
lab/trust-lab deploy
```

Builds each node from the working tree and switches it (production:
`colmena apply` from CI today; the plan is for nodes to pull and apply their own
configuration). A switch never restarts OpenBao, because a restart reseals it;
`deploy` says which nodes still run the old configuration. Restart those one at
a time, followers first, unsealing each before the next.

## Pull deployment

**Purpose.** Deploy as a site without push access to its nodes does: merge, and
let the nodes fetch, check and switch themselves, one at a time
([pull deployment](../consuming.md#pull-deployment)). Needs a cluster that
passes [the check](#check-the-cluster).

```bash
lab/trust-lab pull       # once
lab/trust-lab publish    # after each change
```

The lab host plays the forge and the cache: an `sshd` of your own user that only
serves the site repository, and an HTTP server for the signed cache, on ports
2222 and 8088 of the `default` network. A host firewall must let the nodes
reach both; `pull` stops if the first node cannot. With `firewalld`, until its
next reload:

```bash
sudo firewall-cmd --zone=libvirt --add-port=2222/tcp --add-port=8088/tcp
```

That is not enough where another rule set drops what the host receives: an
`iptables` `INPUT` policy of drop (`sudo iptables-nft -S INPUT`) wins over what
`firewalld` accepts. There, also, until the next reboot:

```bash
sudo iptables-nft -I INPUT -i virbr0 -p tcp -m multiport --dports 2222,8088 -j ACCEPT
```

`pull` puts a read-only deploy key on each node and switches it, by
push this last time. `publish` does what the site's CI does on a merge: it takes
the tracked files of the working tree, builds every node, fills the cache and
moves `main`. As with every build of the lab, the `.nix` files of the site come
from `lab/site`, so change them there, not in `$state/site`. `publish` also
starts the two servers again after a reboot of the host.

Watch on a node (`lab/trust-lab ssh trust-node-01`):

```bash
sudo trust-rollout revisions                 # per node: evaluated, running
sudo trust-rollout status                    # who holds the rollout lock
journalctl -u comin -u trust-rollout -f
```

If `comin status` shows `Deployment failed` with `user activation for ... failed`,
a login to that node ended while it switched. Run `sudo trust-rollout unlock`
on one node, and do not log in and out of the nodes while they switch: keep one
session open, or none.

A change that restarts OpenBao still needs you, as with push. Once the nodes
follow `main`, a `deploy` puts on a node what was never published: after
`staleAfterSeconds` (15 minutes in the lab) it alerts, until the next
`publish`. After [replacing a node](#replace-a-node), run
`lab/trust-lab pull trust-node-03`.

## SPIRE entries

**Purpose.** Say who gets which identity by merging a file, not by typing
`spire-server entry create` ([declared entries](../consuming.md#declared-spire-entries)).
Needs [pull deployment](#pull-deployment): after `lab/trust-lab pull`,
`trust-node-01` follows the same `main` and writes what
`$state/site/spire/trust.example.org.json` declares.

`trust-node-02` also plays an IAM host: it runs a SPIRE agent, and a demo
workload, `iam-api.service`, that asks for its SVID. The agent proves which host
it is with a certificate `CN=iam` from a CA that the lab makes (`x509pop`), and
`node-iam` in the declaration selects it. Production's node attestor is open
(design assumption A10), and its agents run on the workload hosts, not on the
trust plane.

On `trust-node-01` (`lab/trust-lab ssh trust-node-01`), a minute after `pull`:

```bash
sudo trust-spire verify; echo "exit $?"            # 0: as declared
journalctl -u trust-spire-reconciler -n 20
```

On any other node, the entries are there too, as the servers share a datastore:

```bash
sudo spire-server entry show -socketPath /run/spire/server/private/api.sock
```

The workload receives the identity declared for its unit. On `trust-node-02`:

```bash
sudo systemctl start iam-api
sudo journalctl -u iam-api -n 30 -o cat | grep 'SPIFFE ID'   # .../iam/api
```

Any other process there is refused, for example your own shell:

```bash
sudo spire-agent api fetch x509 -socketPath /run/spire/agent/public/api.sock
# PermissionDenied: no identity issued
```

Repair a manual change. On a node:

```bash
sudo spire-server entry delete -entryID git.iam-api \
  -socketPath /run/spire/server/private/api.sock
```

Within a minute the journal of `trust-node-01` reports the entry created again.

Change the declaration. Edit `$state/site/spire/trust.example.org.json`, for
example the selector of `iam-api` to `systemd:id:other.service`, then merge it:

```bash
lab/trust-lab publish
```

A minute after the nodes switched, `sudo systemctl start iam-api` on
`trust-node-02` fails: nothing declares an identity for that unit any more. Put
the selector back and `publish`.

A file that fails a check changes nothing: add a misspelled field, `publish`,
and the unit fails with an `ALERT:` line that names it. Fix the file and
`publish` again.

## Reboot and upgrade

**One of two ways:** run `lab/trust-lab reboot`, **or** type the commands below.

One node at a time: check the cluster (exit 0), reboot, unseal, check again.
Only then the next. To upgrade, `deploy` first. Followers first, the leader
last.

## Certificate renewal

**One of two ways:** run `lab/trust-lab renew`, **or** type the commands below.

Node certificates come from OpenBao and are renewed in place; etcd and Patroni
keep running:

```bash
on trust-node-01 sudo env TRUST_CERT_RENEW_PERCENT=100 trust-node-certs renew
```

Transport certificates are yearly and offline: repeat
[the signing](tier1-init.md#transport-certificates) from `csr` to `install`,
then restart OpenBao, unseal, and restart `spire-server`. OpenBao reads its
certificate only when it starts.

## Datastore CA replacement

Run `lab/trust-lab replace-ca`, and follow along against
[replacing a datastore CA](../openbao-bootstrap.md#replacing-a-datastore-ca).

**Purpose.** Change the CAs etcd and PostgreSQL trust while SPIRE keeps
working. Production does it before the yearly end of a CA.

Watch for, in order: both certificates in `$state/site/pki/pki-db.pem`; each
node deployed and healthy before the next; the signer switched by `bao apply`;
new node certificates; the old issuer and key named to `--prune`.

## Secure Boot key rotation

**One of two ways:** run `lab/trust-lab rotate-sb`, **or** type the commands
below.

**Purpose.** Change the signing key, and see what the TPM does when the boot
chain changes; a firmware update looks the same. Have the recovery passphrase
ready.

Node (`lab/trust-lab ssh trust-node-03`):

```bash
sudo trust-secureboot rotate
```

It makes new keys, installs the boot loader so that the boot files are signed
with them, checks the signatures and replaces the key files on the boot
partition. Read the output. **If it ends in an error, do not reboot:** the
firmware would refuse to start the machine. Fix the cause and run
`sudo trust-secureboot resign`
([recovery](drills.md#the-firmware-refuses-to-boot), if the node was rebooted
already).

Watch the console (`virsh -c qemu:///system console trust-lab-node-03`) and
reboot the node. The boot stops at a passphrase prompt: the TPM did not release
the key. Type the recovery passphrase. Then on the node, bind the disk to the
new boot state:

```bash
sudo trust-disk enroll      # asks for the recovery passphrase
sudo rm -rf /var/lib/sbctl/backup
sudo systemctl reboot       # comes up on its own
```

The node certificate keys were sealed to the old boot state too. New ones come
from the node's own OpenBao, so [unseal it](#unseal-after-a-restart) first.
Then, on the node:

```bash
sudo systemctl reset-failed trust-certs-restore trust-certs-renew
sudo systemctl start trust-certs-renew
sudo systemctl restart trust-certs-restore
sudo systemctl reset-failed etcd patroni spire-server
sudo systemctl restart --no-block etcd patroni spire-server
```

## Replace a node

**Purpose.** A node's hardware is gone. Remove the old member, build a new one
with the same name, join it.

The lab cannot pause this halfway, as creating the new virtual machine is the
script's job. Run it and follow along against
[replacing a node](../node-operations.md#replacing-a-node):

```bash
lab/trust-lab replace trust-node-03    # destroys that VM and its disk
```

Watch for, in order: the old member removed from Raft and from etcd; the disk
encrypted and new Secure Boot keys; the passphrase typed once; the TPM
enrolment; new transport certificates; two shares submitted; the new member
added to etcd. If the node was the one the others join, another takes that role.
