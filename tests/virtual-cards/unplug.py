# SPDX-License-Identifier: Apache-2.0
"""`lab/card` waits for a real device to leave before it puts a virtual card in:
the ceremony tool can see the card gone while `pcscd` still lists its reader, and
giving up there kills the tool in the middle of a run.

    unplug.py LAB_CARD
"""

import importlib.util
import sys
from importlib.machinery import SourceFileLoader

loader = SourceFileLoader("lab_card", sys.argv[1])
card = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(card)

VIRTUAL = "Virtual PCD 00 00"
REAL = "Yubico YubiKey OTP+FIDO+CCID 00 00"

# the device is still listed for the first looks, then gone
listings = [[VIRTUAL, REAL]] * 3
card.readers = lambda: listings.pop(0) if listings else [VIRTUAL]
card.only_virtual_readers()
assert not listings, "did not wait for the reader to go"

# one that stays is still refused
card.UNPLUG_WAIT = 0.5
card.readers = lambda: [VIRTUAL, REAL]
try:
    card.only_virtual_readers()
except SystemExit as refused:
    assert "unplug the real card" in str(refused), refused
else:
    sys.exit("a virtual card would go in beside a real device")

print("ok")
