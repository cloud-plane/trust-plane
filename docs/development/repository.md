---
title: "Development: Repository and Module Merge"
linkTitle: "Repository"
weight: 2
---

## Repository map

| Path                    | What it is                                                                                                                                                                                                                                                                                                            |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `flake.nix`             | The whole build: inputs, `nixosModules`, `packages`, `devShells`, `formatter`, `nixosConfigurations`, `colmenaHive`, `checks`                                                                                                                                                                                         |
| `flake.lock`            | Locked inputs (nixpkgs `nixos-26.05`, lanzaboote, colmena). Commit it; update with `nix flake update`                                                                                                                                                                                                                 |
| `modules/`              | Reusable NixOS modules: `trust.*` options. Importable by any NixOS system (ours or external)                                                                                                                                                                                                                          |
| `hosts/`                | The reference Tier 1 fleet: three nodes, hardware and site placeholders, built with `lib.mkFleet`. Feeds `nixosConfigurations` **and** the colmena hive                                                                                                                                                               |
| `lib/`                  | `mkFleet.nix`: the fleet builder exported as `lib.mkFleet` for downstream repositories                                                                                                                                                                                                                                |
| `templates/fleet/`      | Skeleton downstream flake (`nix flake init -t`). See [Consuming](consuming.md)                                                                                                                                                                                                                                        |
| `pkgs/trust-tpm-tools/` | Shell tools for the TPM unseal key                                                                                                                                                                                                                                                                                    |
| `pkgs/trust-rollout/`   | `trust-rollout`, the rollout gate of pull deployment (design 7.5), in Python over `comin`'s gRPC interface and `etcdctl`                                                                                                                                                                                              |
| `pkgs/trust-ops/`       | Rust workspace for the operator tooling (design 12): `trust-ops-core` (roster, audit chain, Shamir, secrets, the shared `[LEVEL]` log), the online `trust-ops` CLI ([reference](tier1-cli.md)) and the offline `trust-ops-tier0` CLI (a separate package, no network crates); `cargo test` runs in the package builds |
| `pkgs/virtual-card/`    | Test-only: Nitrokey's OpenPGP and PIV applets as one virtual card behind `vpcd`, for the `virtual-card`, `piv-vpcd` and `lab-ceremony` checks and the lab                                                                                                                                                             |
| `lab/card`              | The lab's one-file virtual cards, and recorded real ones (the `lab-card` check, with `tests/virtual-cards/`)                                                                                                                                                                                                          |
| `lab/ceremony/`         | The lab's offline ceremony machine with four virtual cards (the `lab-ceremony` package and check)                                                                                                                                                                                                                     |
| `tests/`                | NixOS VM tests, `lib/pki.nix`, the playground and a real-TPM smoke script                                                                                                                                                                                                                                             |
| `book/`                 | mdBook wiring for `docs/`: `SUMMARY.md`, `book.toml`, `default.nix` (stages + builds), `lint.sh`                                                                                                                                                                                                                      |
| `docs/`                 | Design docs (`docs/design/`, section numbers are global), developer guide (`docs/development/`), `docs/ROADMAP.md`                                                                                                                                                                                                    |
| `.github/`              | `workflows/ci.yml` and `dependabot.yml`                                                                                                                                                                                                                                                                               |

## Flake inputs

| Input        | Locked to          | Used for                                                     |
| ------------ | ------------------ | ------------------------------------------------------------ |
| `nixpkgs`    | `nixos-26.05`      | Everything; `legacyPackages.<system>` is the pkgs everywhere |
| `lanzaboote` | nix-community HEAD | Measured/Secure Boot UKI for the hosts (design 4.3)          |
| `comin`      | `v0.15.0`          | The node's pull deployment agent (design 7.5)                |
| `colmena`    | zhaofengli/colmena | Fleet deployment by push (design 7.5)                        |

`lanzaboote`, `colmena` and `comin` use `inputs.nixpkgs.follows = "nixpkgs"`, so
there is exactly one nixpkgs in the graph.

Supported systems: `x86_64-linux` and `aarch64-linux` for `packages`,
`devShells` and `formatter`. **Hosts and `checks` are x86_64-linux only**
(`hosts/default.nix` hardcodes the system; `checks` is generated for
`x86_64-linux` only in `flake.nix`).

Shallow-merge trap: adding a per-system package attribute with `//` at the top
level replaces the whole system attrset. Merge inside `forAllSystems` instead.

## Layering

```
nixpkgs 26.05 (openbao, spire, patroni, etcd, tpm2-tools, systemd, ...)
    |
    +-- modules/          <- this repo's `trust.*` NixOS modules
    |       |
    |       +-- pkgs/trust-tpm-tools  (consumed by trust.tpmUnseal)
    |
    +-- hosts/            <- fleet: which modules, which settings, per node
            |
            +--> nixosConfigurations.trust-node-0{1,2,3}   (deployable closures)
            +--> colmenaHive                                 (same configs + deploy metadata)
            |
            +--> tests/     <- import self.nixosModules.default and build VMs
```

## The module bundle

`modules/default.nix` is just a bundle that imports the eight modules, in this
order:

```
trust-common.nix   -> options.trust.domain, options.trust.tier1Nodes (shared base)
tpm-unseal.nix     -> options.trust.tpmUnseal  + openbao-unseal.service
openbao-root.nix   -> options.trust.openbaoRoot + services.openbao config
spire-db.nix       -> options.trust.spireDb     + etcd/patroni/postgresql
node-certs.nix     -> options.trust.nodeCerts   + certificate restore/renew units
node-tls.nix        -> options.trust.nodeTls       + trust-tls (keys, requests, certificates)
disk-encryption.nix -> options.trust.diskEncryption + initrd unlock, trust-disk
disk-layout.nix    -> options.trust.diskLayout  + the partitions, for disko and nixos-anywhere
pull.nix           -> options.trust.pull        + comin, substituter, rollout gate (not in the bundle)
measured-boot.nix  -> lanzaboote settings of a host, trust-secureboot (not in the bundle)
spire.nix          -> options.trust.spire.{server,agent} + services.spire
spire-reconciler.nix -> options.trust.spire.reconciler + trust-spire, its unit and timer (imported by spire.nix)
admin-access.nix   -> options.trust.adminAccess + sshd/sudo/pam/nftables/auditd
```

Any module can be imported standalone via the flake (`nixosModules.tpm-unseal`,
...), but hosts always import the bundle (`self.nixosModules.default`). The
modules are decoupled: they do not import each other; they coordinate through
`trust.*` options and through a systemd ordering contract: anything that needs
secrets or the trust-plane network orders itself after `openbao-unseal.service`
(design 4.3). Every option is listed in the generated generated options
reference (`options.md` in the built site).

## Module interactions (the runtime merge)

The modules only produce _configuration_; the runtime behaviour emerges from how
the settings interlock:

- `trust.openbaoRoot` configures `services.openbao` with **two listeners**: the
  TLS API/cluster listener (certs delivered via systemd credentials,
  `LoadCredential=tls.crt/tls.key`) and a **local-only unix socket**
  (`trust.tpmUnseal.openbaoSocket`, default `/run/openbao/openbao.sock`) that
  the unseal helper uses. The hosts set `trust.openbaoRoot.joinPeers` on the
  non-bootstrap nodes (empty on the bootstrap node); the module turns that into
  `retry_join` entries that verify the leader against `tls.caFile`.
- `trust.tpmUnseal` writes `/etc/trust/tpm.env` (`TRUST_SEALED_DIR`,
  `TRUST_POLICY_PCRS`, `TRUST_LOCK_PCR`, `TRUST_OPENBAO_SOCKET`,
  `TRUST_UNSEAL_TIMEOUT`) and starts `openbao-unseal.service` (oneshot,
  `After=Requires=openbao.service`). The service runs `trust-openbao-unseal`
  (from the tools package), which reads exactly that env file via
  `pkgs/trust-tpm-tools/common.sh`. That env file is the contract between the
  NixOS side and the shell tools.
- The sealed object is bound to `policyPcrs` **plus** `lockPcr`. After a
  successful unseal the service extends the lock PCR, so any later unseal fails
  until reboot (`RestartPreventExitStatus=3` in the unit). **Consequence:**
  `systemctl restart openbao.service` reseals the node and the lock PCR then
  blocks re-unseal; recover by rebooting (see `modules/tier1-profile.nix` and
  design 4.3).
- `trust.spireDb` runs PostgreSQL under Patroni with a 3-member etcd DCS, all
  mTLS. It asserts exactly three nodes, that this host is one of them, and that
  nftables is on (it opens peer ports via
  `networking.firewall.extraInputRules`). The `spire` DB/role are _not_ created
  here; the day-0 ceremony creates them. Clients authenticate with cert-only
  auth (`pg_hba` `cert clientcert=verify-full`) and `pg_ident` maps certificate
  CN `spire-server` to role `spire`.
- `trust.spire.server` connects to the DB with `sslmode=verify-full` (a
  comma-separated host list lets the driver follow the Patroni leader), uses a
  **disk KeyManager** (so that it restarts while OpenBao is down) and a **vault
  UpstreamAuthority** (OpenBao `pki-spire` mount, cert auth). Its certificates
  and keys are passed as systemd credentials, so a renewed file takes effect on
  restart. No node attestor is chosen; the site configures one. The agent
  section is for downstream workloads.
- `trust.nodeCerts` issues the database certificates from OpenBao `pki-etcd` and
  `pki-db`, keeps their keys sealed to the TPM and renews them (design 4.4).
- `trust.adminAccess` sets `users.mutableUsers = false`, locks root, configures
  sshd (`PermitRootLogin no`, key-only, `AllowUsers` = declared users +
  `extraAllowedUsers`, agent forwarding allowed **only** for admins via a
  trailing `Match User` block), opens SSH to the bastion sources in nftables,
  restricts the `sudo` setuid wrapper to group `trust-sudo`, gives operators a
  NOPASSWD allowlist of exact commands, and lets admins authenticate to sudo
  with their SSH key through `pam_ssh_agent_auth` (`security.pam.rssh`).
  `auditd` records privileged `execve`s (`-k exec`).

## The fleet

`hosts/default.nix` is imported by the flake with `{ lib, inputs, self }` and
calls `lib/mkFleet.nix` (also exported as `lib.mkFleet`; see
[Consuming](consuming.md)) with the three placeholder nodes. It returns **one
fleet definition** consumed twice:

```
fleet = import ./hosts { inherit lib inputs self; }

nixosConfigurations = fleet.nixosConfigurations   # lib.nixosSystem per node
colmenaHive         = colmena.lib.makeHive fleet.colmena
```

Per node, `mkFleet` merges, in order:

1. `self.nixosModules.default`: the trust-plane module bundle,
2. `inputs.lanzaboote.nixosModules.lanzaboote`: measured boot,
3. `self.nixosModules.tier1` (`modules/tier1-profile.nix`): shared Tier 1
   settings: `system.stateVersion` (a `mkDefault`), lanzaboote with the `sbctl`
   PKI bundle at `/var/lib/sbctl`, systemd initrd, no swap (secrets must not be
   swapped), all trust-plane services enabled with their TLS/ceremony paths, and
   the `deploy` account + sudo rules used by colmena to push (design 7.5). It
   carries **no** administrators or networks,
4. a per-node attrset: `networking.hostName`, `trust.tier1Nodes` (all nodes),
   `trust.openbaoRoot.joinPeers` (bootstrap node: none; others: the bootstrap),
   and `trust.spireDb.nodes` (host name -> address),
5. the caller's `extraModules`: for the reference fleet,
   `hosts/hardware-placeholder.nix` (`mkDefault` file systems and host platform,
   replaced by each machine's generated hardware config) and
   `hosts/site-placeholder.nix` (the `REPLACE-ME` accounts and the bastion
   network),
6. the node's own `modules`.

`fleet.colmena` adds `meta.nixpkgs` (required by colmena) plus per-node
`deployment` blocks (`targetHost`, `targetUser = "deploy"`, `tags = [ "tier1" ]`
plus the node's tags). Addresses are placeholders until the management network
is final (see design 7.5). To add a node, see [Extending](extending.md).
