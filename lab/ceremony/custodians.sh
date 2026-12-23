# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash
#
# What the five custodians do before a ceremony, on their virtual cards: a key
# generated on the card with touch on for decryption, the factory management
# key replaced, the public key handed over. Writes t0-N.json into DIR.
#
#   lab-custodians DIR
set -euo pipefail
out=${1:?usage: lab-custodians DIR}
mkdir -p "$out"
[ -d "$HOME/.gnupg" ] || mkdir -m 700 "$HOME/.gnupg"
echo disable-ccid >"$HOME/.gnupg/scdaemon.conf"

# scdaemon holds the reader: stop it before the card changes hands
release() {
  gpgconf --kill all
  while pgrep -u "$(id -u)" -x scdaemon >/dev/null; do sleep 0.2; done
}

for n in 1 2 3 4 5; do
  card insert "$n"
  for _ in $(seq 60); do gpg --card-status >/dev/null 2>&1 && break; sleep 1; done
  python3 -I "$PROVISION" "t0-$n" "t0-$n@trust-lab.invalid"
  fpr=$(gpg --card-status --with-colons | awk -F: '$1 == "fpr" {print $2; exit}')
  jq -n --arg name "t0-$n" --arg fpr "$fpr" --arg serial "$((0xc0ffee00 + n))" \
    --arg armor "$(gpg --armor --export "$fpr")" \
    '{name: $name, card_serial: $serial, fingerprint: $fpr, public_key_armor: $armor}' \
    >"$out/t0-$n.json"
  release
  python3 -I "$SET_KEY" "$MANAGEMENT_KEY"
  card remove
done
sync
