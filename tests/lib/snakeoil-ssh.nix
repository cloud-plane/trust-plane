# SPDX-License-Identifier: Apache-2.0
# A public test key pair for VM tests. Never use it outside them.
{ pkgs }:
{
  # The snake-oil Ed25519 key pair from the OpenSSH fuzz tests
  # (regress/misc/fuzz-harness/fixed-keys.h) — the same test keys
  # nixpkgs ships in nixos/tests/ssh-keys.nix. Inlined rather than
  # imported from ${pkgs.path} because dereferencing the nixpkgs source
  # store path is flaky under cached CI flakes (the path can be
  # invalidated while the rest of the evaluation reads a different copy).
  snakeOilEd25519PublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDPQXmEVMVLmeFRyafKMVWgPDkv8/uRBTwmcEDatZzMD snakeoil";

  snakeOilEd25519PrivateKey = pkgs.writeText "privkey.snakeoil" ''
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
    QyNTUxOQAAACAz0F5hFTFS5nhUcmnyjFVoDw5L/P7kQU8JnBA2rWczAwAAAIhWlP99VpT/
    fQAAAAtzc2gtZWQyNTUxOQAAACAz0F5hFTFS5nhUcmnyjFVoDw5L/P7kQU8JnBA2rWczAw
    AAAEDE1rlcMC0s0X3TKVZAOVavZOywwkXw8tO5dLObxaCMEDPQXmEVMVLmeFRyafKMVWgP
    Dkv8/uRBTwmcEDatZzMDAAAAAAECAwQF
    -----END OPENSSH PRIVATE KEY-----
  '';
}
