---
title: "Development: Consuming trust-plane"
linkTitle: "Consuming"
weight: 7
---

trust-plane is meant to be an **upstream** flake. A site repository (the
downstream) pins it as an input and supplies everything site-specific: node
names and addresses, hardware, administrators and their FIDO2 keys, management
networks, TLS material paths. The upstream owns the modules, the Tier 1 baseline
and the fleet builder.

## What upstream exports

| Output                     | Purpose                                                                                                                                      |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `nixosModules.default`     | The `trust.*` option set (all six modules). Enables nothing by itself                                                                        |
| `nixosModules.<component>` | Each module on its own (`tpm-unseal`, `openbao-root`, `spire-db`, `spire`, `admin-access`, `trust-common`)                                   |
| `nixosModules.disk-layout` | `trust.diskLayout`, with `disko`: [installing a node](#installing-a-node)                                                                    |
| `nixosModules.pull`        | `trust.pull`, with `comin`: [pull deployment](#pull-deployment); part of `tier1`                                                                              |
| `nixosModules.tier1`       | The Tier 1 baseline: enables every service with the standard TLS and ceremony paths, lanzaboote, no swap, the `deploy` account and sudo rule |
| `lib.mkFleet`              | Builds `nixosConfigurations` and a colmena hive definition from a node description                                                           |
| `lib.mkInventory`          | Derives the Tier 1 roster (`trust-ops --manifest`) from the fleet, so nodes, URLs and SSH keys are declared once                             |
| `lib.mkBaoConfig`          | [What the root OpenBao must hold](openbao-bootstrap.md#the-declared-configuration)                                                           |
| `templates.fleet`          | A skeleton downstream flake                                                                                                                  |

`nixosModules.tier1` sets no site data. It does not declare administrators or
the bastion network; you must set `trust.adminAccess.users` and
`trust.adminAccess.bastionSources` yourself (`bastionSources` has no default, so
evaluation fails without it).

## Start a downstream repository

```bash
mkdir my-fleet && cd my-fleet
nix flake init -t github:cloud-plane/trust-plane#fleet
git init && git add -A
```

The template contains:

| File                  | What you edit                                                                |
| --------------------- | ---------------------------------------------------------------------------- |
| `flake.nix`           | The node list: name, management `address`, per-node `modules`                |
| `site.nix`            | Administrators (`role`, FIDO2 `sshKeys`), `bastionSources`, deploy key       |
| `hardware/<node>.nix` | Each machine's `nixos-generate-config --no-filesystems` output, and its disk |

Then, as in this repository:

```bash
nix build .#nixosConfigurations.trust-node-01.config.system.build.toplevel
colmena apply --on @tier1      # by a trust-plane deployer (design 7.5)
```

## Pull deployment

A node can instead follow the `main` of the site repository (design 7.5).
`lib.mkFleet` includes the module; it does nothing until enabled, for example in
`site.nix`:

```nix
trust.pull = {
  enable = true;
  url = "ssh://git@forge.example/site.git";
  sshKeyFile = "/var/lib/trust/pull/deploy-key"; # read-only, put there by hand
  knownHostsFile = "/var/lib/trust/pull/known_hosts";
  signers.sshKeys = [ "ssh-ed25519 AAAA..." ];
  cache = {
    url = "https://cache.example";
    publicKey = "site-1:...";
  };
};
```

Over HTTPS, give `tokenFile` instead of `sshKeyFile`; the user name sent with
the token is the one in the URL, `x-access-token` if it names none.

The node then builds nothing and substitutes from this cache alone, so the
site's CI publishes each node's closure before the merge reaches the nodes.
Without the rollout gate every deployment waits for root:
`comin confirmation show`, then `comin confirmation accept`, one node at a time.

`trust.pull.rollout.enable = true` has `trust-rollout` confirm instead, on one
node at a time, holding a lock in etcd. The Tier 1 profile supplies the etcd of
the cluster and its health check. Enable it once the cluster is initialised and
healthy. A deployment or check that fails leaves the lock held: after the fix is merged and the nodes have it,
`trust-rollout unlock` on one node, as root. `trust-rollout lock <name>` holds
the nodes back, for example during a push. A new version of the gate takes
effect at its next restart, not at the switch that brings it.

With or without the gate, `trust-rollout-report.service` logs at priority `err`,
with the prefix `ALERT:`, a node behind `main` for longer than
`rollout.staleAfterSeconds` (an hour), for any reason, a held lock included.
Nothing is judged in the first ten minutes after a boot, except on a node that
was already behind before it. Where `rollout.etcd.endpoints` are set (the Tier 1
profile sets them), each node also reports what it has evaluated and runs
(`trust-rollout revisions`) and alerts on a peer silent for as long, or one in
`rollout.peers` that has never reported. A lock kept after a failed deployment is alerted at once, and
repeated, by `trust-rollout.service`. Forward and page on these: nothing else
does.
After removing a node, `trust-rollout forget <node>`.

## Declared SPIRE entries

`trust.spire.reconciler`, part of `nixosModules.spire`, writes the registration
entries declared in `spire/<trust domain>.json` of the site repository to the
SPIRE server of its node (design 14.1 has the format). Run it on one node of a
site.

On the Tier 1 profile, name that node to `lib.mkFleet` as `spireReconcilerNode`.
A site under pull deployment needs nothing else: the reconciler follows the
`trust.pull` repository with its key (or token) and signers, and any of these
can be set apart. `mkFleet` does not stop a second node from setting `enable`.

Without pull deployment, or without the profile, set it up on the node:

```nix
trust.spire.reconciler = {
  enable = true;
  url = "ssh://git@github.com/example/site.git";
  sshKeyFile = "/var/lib/trust/spire-reconcile/deploy-key"; # read-only, put there by hand
  knownHostsFile = "/var/lib/trust/spire-reconcile/known_hosts";
  signers.sshKeys = [ "ssh-ed25519 AAAA..." ];
};
```

Over HTTPS, give `tokenFile` instead of `sshKeyFile`. Protect the branch so that
a merge takes two approvals, one of them a security officer for `spire/`: the
node checks the signature and the history of the head, not the approvals.

On that node, as root, `trust-spire verify` compares and writes nothing, and
`trust-spire apply` writes. `apply --max-deletions N` allows a run more
deletions than `deleteLimit`, and `apply --prune <entry ID>` deletes an entry
the file does not manage. Alerts are journal entries of priority `err` from
`trust-spire-reconciler.service`, starting with `ALERT:`; forward and page on
them.

## `lib.mkFleet`

```nix
trust-plane.lib.mkFleet {
  nodes = {
    trust-node-01 = { address = "10.0.0.11"; modules = [ ./hw/01.nix ]; tags = [ "dc1" ]; };
    # ...
  };
  extraModules = [ ./site.nix ];      # applied to every node
  system = "x86_64-linux";            # default
  bootstrapNode = "trust-node-01";    # default: first node by name
  includeTier1Profile = true;         # default; false = bring your own baseline
  deployUser = "deploy";              # colmena targetUser
  spireReconcilerNode = null;         # node that writes the declared SPIRE entries
  operatorTrustFile = null;           # pinned operator pool; non-null enables the operator listener
}
```

It returns `{ names, nixosConfigurations, colmena }`. Per node it merges the
module bundle, lanzaboote, the disk layout, the tier1 profile, the generated
per-node settings (`networking.hostName`, `trust.tier1Nodes`,
`trust.openbaoRoot.joinPeers`, `trust.spireDb.nodes` from the addresses), then
your `extraModules`, then that node's `modules`. Feed `colmena` to
`colmena.lib.makeHive` in your flake.

Rules of thumb:

- Override upstream defaults with plain assignments or `lib.mkForce`. Upstream
  baseline values that you are expected to change use `lib.mkDefault`
  (`system.stateVersion`).
- Keep one nixpkgs: `inputs.nixpkgs.follows = "trust-plane/nixpkgs"`, as the
  template does.
- Never commit secrets. Ceremony and TLS material stay in host paths under
  `/var/lib/trust`; the downstream only names those paths.
- Run the upstream VM tests against a new trust-plane revision before bumping
  the pin; the downstream repository only needs to evaluate and build its hosts.

## Installing a node

A tier1 node has an encrypted root (`trust.diskEncryption`). The installer
creates it; there is no in-place conversion. The partitions are described once,
by `trust.diskLayout` ([disko](https://github.com/nix-community/disko)): an ESP
and a LUKS2 root on the disk you name. The node takes its mounts from it, so its
hardware configuration lists no filesystem.

```nix
trust.diskLayout = {
  enable = true;
  disk = "/dev/disk/by-id/nvme-eui.0000000000000000"; # everything on it is destroyed
};
```

[nixos-anywhere](https://github.com/nix-community/nixos-anywhere) (in this
repository's `nix develop`) writes the layout and installs the system over SSH.
Boot the NixOS installer with the firmware's Secure Boot key store empty, and
add your SSH key for `root`. Read the installer's host key fingerprint on its
console (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) and compare it when
`ssh` asks:

```bash
n=trust-node-01
host=root@10.0.0.11

# The recovery passphrase, one per node: escrow it first.
ssh -t "$host" 'umask 077; read -rsp "passphrase: " p; printf %s "$p" > /run/recovery'

nixos-anywhere --phases disko,install --flake ".#$n" "$host"
```

`nixos-anywhere` does not check the host key, whatever `--ssh-option` says. So
do not give it the passphrase (`--disk-encryption-keys`): send it over your own
`ssh`, as above. The layout makes the Secure Boot signing key on the encrypted
root before the install, so the key never leaves the node. It puts the public
keys for the firmware on the boot partition, with Microsoft's unless
`boot.lanzaboote.autoEnrollKeys.includeMicrosoftKeys` says otherwise.

A shorter form lets `nixos-anywhere` carry the passphrase, in one command:

```bash
nixos-anywhere --phases disko,install \
  --disk-encryption-keys /run/recovery <(pass trust/$n/recovery) \
  --flake ".#$n" "$host"
```

The passphrase then goes to whatever answers at that address. Use it only where
nobody else can: a direct cable or an isolated provisioning network.

The partitions and the LUKS volume it makes, and how to open them again, are in
[opening a node's disk](node-operations.md#opening-a-nodes-disk).

Then reboot. `systemd-boot` enrols the keys into firmware in setup mode, without
asking, and restarts; some firmware also needs Secure Boot switched on. The boot
asks for the recovery passphrase on the console. Run `trust-disk enroll` as root
and reboot: from then on the TPM unlocks the disk. It refuses while Secure Boot
is off.
After a change of the Secure Boot keys, boot with the passphrase and run
`trust-disk enroll` again
([Secure Boot key rotation](node-operations.md#secure-boot-key-rotation)). A
node installed without the key files on its boot partition gets them with
`trust-secureboot resign`.

The [dev lab](lab/index.md) runs these steps on virtual machines, by script or
by hand; real hardware has not been tried.

## Transport certificates

The OpenBao listener and the node's client certificate come from the offline
transport CA (design 4.3, 4.4). The keys are made on the node by `trust-tls`
(`trust.nodeTls`, on in the Tier 1 profile); only requests and certificates are
carried to the [ceremony](../design/tier0/cli.md) and back. On each node, as
root:

```bash
trust-tls install root < root.pem       # compare its printed fingerprint with the ceremony's
trust-tls csr server > server.csr       # ticket: profile node, SAN = node name and address
trust-tls csr client > client.csr       # ticket: profile node, SAN = node name
```

Sign both requests (`ca sign --ca transport --site <site>`, subject = node
name), carry the `chain.pem` of each back and install it:

```bash
trust-tls install server < server.chain.pem
trust-tls install client < client.chain.pem
trust-tls status
systemctl reset-failed openbao && systemctl start openbao
```

`install` refuses a certificate that is not for this node's key, does not name
the node or does not chain to the installed root, and refuses to change the root
without `--replace`. `reset-failed` is needed because OpenBao has been
restart-looping into systemd's start limit while the files were missing.

For the yearly renewal, run `csr`, sign and `install` again. The key is reused.
OpenBao reads the files when it starts, so a renewed certificate takes effect at
the node's next restart, which reseals it.

## `lib.mkOperatorTrust`

Builds the pinned operator pool for the optional operator listener (design 12.9)
from the roster and the operators' public certificates:

```nix
operatorTrustFile = trust-plane.lib.mkOperatorTrust {
  inherit pkgs;
  manifest = ./manifest.json;             # a checked-in file
  certs = { alice = ./operators/alice.pem; bob = ./operators/bob.pem; };
};
```

The manifest is read at evaluation time, so pass a checked-in file or an
already-parsed attrset, not a derivation output (that would be import from
derivation, which `nix flake check --no-build` cannot evaluate).

Each certificate must match its `operator_cert_sha256` pin (sha256 of the DER)
and must be a leaf, or the build fails. A pin without a certificate, a
certificate without a pin, and a roster with no pinned operator fail at
evaluation. Operators without a pin are not enrolled yet and stay out of the
pool. Removing an operator from the roster and redeploying revokes them.

## `lib.mkInventory`

Derives the Tier 1 roster ([format](tier1-cli.md#the-roster)) from the fleet, so
what the fleet already says is not written a second time:

```nix
inventory = trust-plane.lib.mkInventory {
  inherit pkgs;
  fleet = fleet;                  # the result of lib.mkFleet
  rootOfTrust = "example";
  site = "dus";
  env = "prod";
  threshold = 2;                  # OpenBao unseal threshold
  operators.alice = {
    role = "custodian";           # or "admin"
    fingerprint = "0123…4567";
    publicKey = ./operators/alice.asc;   # armored OpenPGP key: text or path
    cardSerial = "40121570";
    operatorCertSha256 = "…";     # optional: pin of the PIV certificate
  };
  apiCa = ./tls/transport-ca.pem; # optional, the CA clients pin
  health = null;                  # optional
  urlHost = name: ip: ip;         # how a node is addressed in URLs (default: the address)
  committed = ./sites/dus-prod/roster.json;  # the checked-in roster, for the drift check
};
```

It returns `{ manifest, file, write, check }`: the roster as an attrset, as a
JSON file with sorted keys (`inventory.file`), the `write` program and the
`check` derivation. Taken from the fleet: the nodes and addresses, `api_url`
from `trust.openbaoRoot.apiPort`, `operator_url` on exactly the nodes whose
operator listener is enabled, and each operator's `ssh_pub` from
`trust.adminAccess.users.<name>.sshKeys` (an explicit `sshPub` must be one of
those keys, or evaluation fails). Only the roster knows the OpenPGP key,
fingerprint, card serial and certificate pin, so those are arguments. Pass
`inventory.manifest` as `manifest` to `lib.mkOperatorTrust` and one description
feeds both the roster and the listener's trust pool. The roster belongs in the
site repository as `roster.json` of the site directory
([`trust-ops --site-dir`](tier1-cli.md#the-site-directory)), so a change of it
is a reviewed, signed commit that the operators pin by hash. Two things keep the
checked-in file and the fleet from drifting:

- **Generate it.** `inventory.write` is a program (`write-roster SITE-DIR`) that
  renders the roster into `SITE-DIR/roster.json` and prints the sha256 to pin.
  Expose it as a flake app:

  ```nix
  apps.x86_64-linux.write-roster = {
    type = "app";
    program = "${inventory.write}/bin/write-roster";
  };
  ```

  then `nix run .#write-roster -- sites/dus-prod`, and commit the result.

- **Check it.** With `committed` set, `inventory.check` fails the build when the
  checked-in file differs from the derived roster, and shows the diff. Put it in
  `checks` so CI refuses a fleet change whose roster was not regenerated:

  ```nix
  checks.x86_64-linux.roster = inventory.check;
  ```

## The reference fleet

This repository uses `lib.mkFleet` itself: `hosts/default.nix` declares the
three placeholder nodes and passes `hosts/hardware-placeholder.nix` and
`hosts/site-placeholder.nix` (the `alice`/`bob` accounts and bastion network) as
`extraModules`. It is the worked example, and CI builds it.
