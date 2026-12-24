# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash
#
# Write a ceremony directory with one holder, whose card is the virtual one:
# the root and the dev transport CA, both shares in retired certificate objects,
# which cards other than a YubiKey have (design 4.1).
#
#   ceremony.sh HOLDER_PUBKEY_ARMOR FINGERPRINT WORKDIR
set -euo pipefail

mkdir -p "$3/ceremony/tier1"
jq -n --arg fpr "$2" --rawfile pub "$1" '
  def ca: {threshold: 1, holders: [{name: "h1"}]};
  def policy: {card_policy: {touch: "on", min_pin_retries: 3}};
  {
    root_of_trust: "example",
    ca_names: {organization: "Example Corp", unit: "Platform Security", country: "DE"},
    # the serial of the virtual card, c0ffee01, as PIV GET SERIAL gives it
    custodians: [{name: "h1", fingerprint: $fpr, public_key_armor: $pub,
                  card_serial: "3237998081"}],
    root: (ca + policy),
    envs: {dev: ({sites: {loc: {
                    trust_domain: "loc.example.test", piv_object: "5fc10e", transport: ca,
                    transport_names: {dns_names: ["bao-1.example.test"],
                                      ip_ranges: ["10.0.0.0/24"]}}}} + policy)}
  }' > "$3/ceremony/tier0.json"
jq -n --arg fpr "$(printf '%040d' 1)" '
  {version: 1, env: "dev", site: "loc",
   operators: [{name: "op-dev", fingerprint: $fpr, card_serial: "T1-1"}]}' \
  > "$3/ceremony/tier1/dev.json"
