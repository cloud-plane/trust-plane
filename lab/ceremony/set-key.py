# SPDX-License-Identifier: Apache-2.0
"""Replace the factory 3DES management key of the virtual card by AES-256.

The ceremony tool does not speak 3DES, so this is the step an operator does
with the vendor's tool before the first ceremony.

    set-key.py HEX_KEY
"""

import os
import sys

from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, modes
from smartcard.scard import SCARD_RESET_CARD
from smartcard.System import readers

AID = [0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00]
FACTORY_KEY = bytes.fromhex("0102030405060708" * 3)
TDES, AES256 = 0x03, 0x0C


def send(link, apdu, what):
    data, sw1, sw2 = link.transmit(apdu)
    while sw1 == 0x61:
        more, sw1, sw2 = link.transmit([0x00, 0xC0, 0x00, 0x00, sw2])
        data += more
    if (sw1, sw2) != (0x90, 0x00):
        raise SystemExit(f"{what}: status {sw1:02x}{sw2:02x}")
    return bytes(data)


def main(key):
    link = readers()[0].createConnection()
    link.connect(disposition=SCARD_RESET_CARD)
    send(link, [0x00, 0xA4, 0x04, 0x00, len(AID), *AID], "SELECT PIV")
    # mutual authentication with the management key (SP 800-73-4)
    reply = send(
        link, [0x00, 0x87, TDES, 0x9B, 0x04, 0x7C, 0x02, 0x80, 0x00], "witness"
    )
    cipher = Cipher(TripleDES(FACTORY_KEY), modes.ECB())
    opened = cipher.decryptor().update(reply[4:12])
    body = bytes([0x80, 8]) + opened + bytes([0x81, 8]) + os.urandom(8)
    data = bytes([0x7C, len(body)]) + body
    send(link, [0x00, 0x87, TDES, 0x9B, len(data), *data], "response")
    # the Yubico SET MANAGEMENT KEY extension, no touch
    data = [AES256, 0x9B, len(key), *key]
    send(link, [0x00, 0xFF, 0xFF, 0xFF, len(data), *data], "SET MANAGEMENT KEY")
    link.disconnect()


if __name__ == "__main__":
    main(bytes.fromhex(sys.argv[1]))
