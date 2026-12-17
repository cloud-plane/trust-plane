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

  # Operator-driven unseal (design 11 D): sealed boot, threshold, and
  # re-seal/re-unseal in place without a reboot.
  manual-unseal = import ./manual-unseal.nix args;

  # Wrapped-init bootstrap protocol (design 12.7): fast host-side script
  # check, no VM -- test PGP keys stand in for the roster operator keys,
  # the ceremony writes out the encrypted artifacts, and the binding
  # matrix plus threshold unseal pin the protocol end to end.
  bao-init-pgp = import ./bao-init-pgp.nix { inherit pkgs; };

  # Operator listener (design 12.9, A24): a second listener requiring an
  # admin-CA client certificate, enforced while the node is sealed. Host-side,
  # no VM.
  bao-operator-listener = import ./bao-operator-listener.nix { inherit pkgs; };

  # OpenPGP recipient key types accepted by `init -pgp-keys` (A26): RSA-4096,
  # Curve25519, NIST P-384. Host-side, no VM.
  bao-pgp-key-types = import ./bao-pgp-key-types.nix { inherit pkgs; };

  # `trust-ops` Tier 1 CLI against a real OpenBao: mTLS operator listener,
  # wrapped init, artifacts, stdin unseal, audit logs. Host-side, no VM.
  trust-ops-e2e = import ./trust-ops-e2e.nix { inherit pkgs; };
}
