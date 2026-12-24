# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash
#
# The manifest of a 3-of-4 root and dev transport CA held by the custodians of
# lab-custodians, and a stand-in for the operators' export. These cards are not
# YubiKeys, so each CA names a retired certificate object (design 4.1).
#
#
#   lab-manifest CUSTODIAN_DIR CEREMONY_DIR
set -euo pipefail
mkdir -p "$2/tier1" "$2/audit"
jq -s '
  def ca: {threshold: 3, holders: [.[] | {name}]};
  def policy: {card_policy: {touch: "on", min_pin_retries: 3}};
  {
    root_of_trust: "trust-lab",
    custodians: map(del(.real)),
    root: (ca + policy),
    envs: {dev: ({sites: {lab: {
                    trust_domain: "lab.test", piv_object: "5fc10e", transport: ca,
                    transport_names: {dns_names: ["trust-node-01", "trust-node-02", "trust-node-03"],
                                      ip_ranges: ["192.168.122.0/24"]}}}} + policy)}
  }' "$1"/t0-*.json >"$2/tier0.json"
jq -n '{version: 1, env: "dev", site: "lab", operators: [
  {name: "alice", fingerprint: ("A" * 40), card_serial: "LAB-T1-1"}]}' >"$2/tier1/lab.json"
