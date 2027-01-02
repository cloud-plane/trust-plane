# SPDX-License-Identifier: Apache-2.0
{
  self,
  lib,
  pkgs,
}:
let
  args = { inherit self lib pkgs; };
in
{
  # Single-purpose component tests (fast).
  tpm-seal = import ./tpm-seal.nix args;
  admin-access = import ./admin-access.nix args;

  # Cluster scenario: init once, TPM-delivered unseal key, cold start, tamper.
  bao-cluster = import ./bao-cluster.nix args;

  # TPM unseal on a signed lanzaboote image under Secure Boot (design 4.3).
  secure-boot = import ./secure-boot.nix args;

  # SPIRE server and agent under the root OpenBao (design 3.2, 4.4).
  spire = import ./spire.nix args;

  # The declared SPIRE entries of a site, followed from git (design 14).
  spire-reconcile = import ./spire-reconcile.nix args;

  # Encrypted root, unlocked by the TPM in the initrd (design 4.3).
  disk-encryption = import ./disk-encryption.nix args;

  # The encrypted root on the Secure Boot chain, and the rotation of its keys
  # (design 4.3).
  secure-boot-disk = import ./secure-boot-disk.nix args;

  # The partitions an installer writes, `trust.diskLayout` (design 4.3).
  disk-layout = import ./disk-layout.nix args;

  # `trust-tls`: the node's transport keys and certificates (design 4.4).
  node-tls = import ./node-tls.nix args;

  # SPIRE datastore: etcd and Patroni, failover under SPIRE (design 8.4).
  spire-db = import ./spire-db.nix args;

  # The Tier 1 profile from empty nodes to SPIRE, as the operator runs it.
  tier1-cluster = import ./tier1-cluster.nix args;

  # Two sites with their own trust domains, federated (design 13).
  spire-federation = import ./spire-federation.nix args;

  # `trust.pull`: a node follows its site repository (design 7.5).
  pull = import ./pull.nix args;

  # The rollout gate of pull deployment (design 7.5).
  rollout = import ./rollout.nix args;

  # Operator-driven unseal (design 11 D): sealed boot, threshold, and
  # re-seal/re-unseal in place without a reboot.
  manual-unseal = import ./manual-unseal.nix args;

  # Wrapped-init bootstrap protocol (design 12.7): fast host-side script
  # check, no VM -- test PGP keys stand in for the roster operator keys,
  # the ceremony writes out the encrypted artifacts, and the binding
  # matrix plus threshold unseal pin the protocol end to end.
  bao-init-pgp = import ./bao-init-pgp.nix { inherit pkgs; };

  # Operator listener (design 12.9, A24, A27): a second listener requiring a
  # client certificate from a CA pool or a pinned self-signed leaf, enforced
  # while the node is sealed. Host-side, no VM.
  bao-operator-listener = import ./bao-operator-listener.nix { inherit pkgs; };

  # Operator-listener module option (design 12.9): off by default, rendered
  # config when enabled, assertion without a trust pool. Evaluation only.
  openbao-operator-option = import ./openbao-operator-option.nix args;
  bao-config = import ./bao-config.nix args;
  operator-trust = import ./operator-trust.nix args;

  # The trust anchors of the Tier 1 profile (design 13.5). Evaluation only.
  tier1-anchors = import ./tier1-anchors.nix args;

  # Which node runs the SPIRE reconciler and what it follows (design 14.4).
  # Evaluation only.
  tier1-reconciler = import ./tier1-reconciler.nix args;

  # A site's pinned CA reaches the rollout gate as a file of its own (design
  # 7.5). Evaluation only.
  pull-pinned-ca = import ./pull-pinned-ca.nix args;

  # `lib.mkInventory` (design 12.5): the roster derived from the fleet, accepted
  # by `trust-ops roster validate` and by `mkOperatorTrust`. Host-side, no VM.
  inventory = import ./inventory.nix args;

  # OpenPGP recipient key types accepted by `init -pgp-keys` (A26): RSA-4096,
  # Curve25519, NIST P-384. Host-side, no VM.
  bao-pgp-key-types = import ./bao-pgp-key-types.nix { inherit pkgs; };

  # `trust-ops` Tier 1 CLI against a real OpenBao: mTLS operator listener,
  # wrapped init, artifacts, stdin unseal, audit logs. Host-side, no VM.
  trust-ops-e2e = import ./trust-ops-e2e.nix args;

  # Packaging property of the offline `trust-ops-tier0` binary: no network
  # crate in its dependency closure. Its behaviour is tested in Rust
  # (crates/tier0/tests). Host-side, no VM.
  trust-ops-tier0-offline = import ./trust-ops-tier0.nix { inherit pkgs; };

  # The dev build of `trust-ops-tier0` and the tests that need it. Host-side,
  # no VM.
  trust-ops-tier0-ca = import ./trust-ops-tier0-ca.nix { inherit pkgs; };

  # `trust-ops-card` against Nitrokey's PIV and OpenPGP applets, in process
  # (design 4.1, 12.7). Building the package runs `cargo test`. No VM.
  virtual-card = pkgs.callPackage ../pkgs/virtual-card { };

  # The real `trust-ops-tier0` hardware path, `gpg` and `pcscd` included, on
  # the same applets as a virtual card in a VM (design 4.1, 12.7).
  piv-vpcd = import ./piv-vpcd args;

  # The lab's ceremony machine: the shipped tool, 3 of 4, four virtual cards
  # in one reader (design 12.1, 12.7).
  lab-ceremony = import ./lab-ceremony.nix args;

  # The dev lab's one-file virtual cards (lab/card) on the hardware path.
  lab-card = import ./lab-card.nix args;

  # Day-2 unseal: each share decrypted on its operator's virtual card and fed
  # to a real OpenBao (design 10, 12.7).
  card-unseal = import ./card-unseal.nix args;
}
