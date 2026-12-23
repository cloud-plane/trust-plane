# SPDX-License-Identifier: Apache-2.0
#
# The dev build of `trust-ops-tier0` and its test suite, host-side -- no VM, no
# KVM. Building it runs the dev tests (unit tests and the refusals that need no
# card), which is why this check, and not the shipped package, is where they
# run. The ceremony itself, on virtual cards and checked with `openssl` and
# `gpg`, is the `lab-card` check.
{ pkgs, ... }:
pkgs.callPackage ../pkgs/trust-ops {
  crate = "trust-ops-tier0";
  dev = true;
}
