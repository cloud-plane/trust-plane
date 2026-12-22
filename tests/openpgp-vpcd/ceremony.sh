# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash
#
# Run `trust-ops-tier0 ca init` with one holder, whose public key is the one on
# the virtual card: the root, and the transport and admin CAs of dev and stage
# (a dev build refuses prod). The dev build writes the share objects to
# software cards, byte for byte what it would write to a hardware one.
#
#   ceremony.sh HOLDER_PUBKEY_ARMOR FINGERPRINT WORKDIR
set -euo pipefail

mkdir -p "$3/cards/T0-1" "$3/ceremony/tier1"
cp "$1" "$3/holder.asc"
cd "$3"
echo on > cards/T0-1/touch
echo 3 > cards/T0-1/pinretry

jq -n --arg fpr "$2" --rawfile pub holder.asc '
  def ca: {threshold: 1, holders: [{name: "h1"}]};
  def policy: {card_policy: {touch: "on", min_pin_retries: 3}};
  {
    root_of_trust: "example",
    ca_names: {organization: "Example Corp", unit: "Platform Security", country: "DE"},
    custodians: [{name: "h1", fingerprint: $fpr, public_key_armor: $pub, card_serial: "T0-1"}],
    root: (ca + policy),
    envs: ([ "dev", "stage" ]
           | map({key: ., value: ({transport: ca, admin: ca} + policy)}) | from_entries)
  }' > ceremony/tier0.json

n=1
for env in dev stage; do
  jq -n --arg env "$env" --arg fpr "$(printf '%040d' $n)" --arg serial "T1-$n" '
    {version: 1, env: $env, site: "loc",
     operators: [{name: "op-\($env)", fingerprint: $fpr, card_serial: $serial}]}' \
    > "ceremony/tier1/$env.json"
  n=$((n + 1))
done

pin=$(sha256sum ceremony/tier0.json | cut -d' ' -f1)
export TRUST_OPS_SIMULATED_ROOT_OK=1
init() {
  trust-ops-tier0 ca init --ceremony-dir ceremony --manifest-sha256 "$pin" \
    --degraded --actor ci --cards cards "$@"
}
init --ca root --env dev
for env in dev stage; do
  init --ca transport --env "$env"
  init --ca admin --env "$env"
done
