# shellcheck shell=bash
# shellcheck disable=SC2034 # variables are read by the commands on the pages
# SPDX-License-Identifier: Apache-2.0
#
# Shell setup for working the dev lab by hand (docs/development/lab). Source it
# from the repository root, inside `nix develop`, after `lab/trust-lab create`.

state=${TRUST_LAB_DIR:-$HOME/trust-lab}/state
flake="git+file://$state/site"
export TRUST_OPS_SITE_DIR=$state/site/roster
export TRUST_OPS_NODE=trust-node-01

# Tier 0: the ceremony directory, the software cards, the people, the tickets.
# Point all four elsewhere to rehearse without touching the lab's root.
C=$state/ceremony
K=$state/cards
P=$state/people
T=$state/tickets

nix build .#trust-ops -o result-trust-ops

sha() { sha256sum "$1" | cut -d' ' -f1; }

# The operator tool, pinned to the roster. In production the hash comes from the
# signed commit, not from the file it checks.
trust_ops() {
  TRUST_OPS_ROSTER_SHA256=$(sha "$TRUST_OPS_SITE_DIR/roster.json") result-trust-ops/bin/trust-ops "$@"
}

# A command on a node, as the admin account: on NODE COMMAND...
on() {
  local node=$1
  shift
  lab/trust-lab ssh "$node" -- "$@"
}

# A root shell on a node that runs the installer: installer NODE [COMMAND...]
installer() {
  local node=$1
  shift
  ssh -i "$state/automation" -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no \
    "root@192.168.122.1${node##*-0}" "$@"
}

# A short-lived token of a certificate identity: login alice|ci|emergency
login() {
  trust_ops bao login --as "$1" \
    --client-cert "$state/identities/$1.pem" \
    --client-key "$state/identities/$1.key"
}

# What a person decrypts with their own key, to stdout only.
unwrap() {
  gpg --homedir "$state/people/$1" --batch --quiet --pinentry-mode loopback --passphrase '' --decrypt "$2"
}
share() { unwrap "$1" "$state/init/$1.pgp"; } # alice, bob or carol
roottoken() { unwrap bob "$state/init/root-token.pgp"; }
