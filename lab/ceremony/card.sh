# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash
#
# The one reader of the ceremony machine: put a custodian's virtual card in, or
# take it out. A card is a service; the reader holds one at a time.
#
#   card insert N|SERIAL    N is 1 to 5
#   card remove
#   card status
set -euo pipefail

inserted() {
  systemctl list-units --plain --no-legend --state=active 'virtual-card@*' | awk '{print $1}'
}

remove() {
  local unit
  for unit in $(inserted); do
    systemctl stop "$unit"
    # pcscd polls the reader: a card swapped faster than that can go unnoticed
    sleep 1
  done
}

case ${1:-status} in
  insert)
    n=${2:?card insert N or SERIAL}
    # the serial the tool prints is c0ffee0N in decimal
    if [ "$n" -gt 5 ]; then n=$((n - 0xc0ffee00)); fi
    if [ "$n" -lt 1 ] || [ "$n" -gt 5 ]; then
      echo "no such card: $2" >&2
      exit 1
    fi
    remove
    systemctl start "virtual-card@$n.service"
    echo "inserted card $n (serial $((0xc0ffee00 + n)))"
    ;;
  remove) remove ;;
  status) inserted | grep . || echo "reader empty" ;;
  *)
    echo "usage: card insert N|SERIAL | remove | status" >&2
    exit 1
    ;;
esac
