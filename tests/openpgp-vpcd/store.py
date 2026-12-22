# SPDX-License-Identifier: Apache-2.0
"""Keep share objects in the OpenPGP private use data object 0102.

The spike's question: can one data object of the OpenPGP applet hold what the
PIV data objects hold today (design 4.1), with the same gating: anyone reads,
writing needs the admin PIN. The objects are packed as `u16 length || bytes`.

    store.py write FILE...     pack the files into 0102
    store.py read DIR          unpack 0102 into DIR/0, DIR/1, ...
    store.py limits            check the gating and the size limit
"""

import os
import pathlib
import sys

from smartcard.scard import SCARD_RESET_CARD
from smartcard.System import readers

AID = [0xD2, 0x76, 0x00, 0x01, 0x24, 0x01]
DO = (0x01, 0x02)
ADMIN_PIN = b"12345678"
MAX_LEN = 4096


def connect():
    """A connection with the OpenPGP applet selected and no PIN verified."""
    link = readers()[0].createConnection()
    link.connect(disposition=SCARD_RESET_CARD)
    check(send(link, [0x00, 0xA4, 0x04, 0x00, len(AID), *AID]), "SELECT")
    return link


def send(link, apdu):
    data, sw1, sw2 = link.transmit(apdu)
    while sw1 == 0x61:
        more, sw1, sw2 = link.transmit([0x00, 0xC0, 0x00, 0x00, sw2])
        data += more
    return bytes(data), sw1 << 8 | sw2


def check(reply, what):
    data, sw = reply
    if sw != 0x9000:
        raise SystemExit(f"{what}: status {sw:04x}")
    return data


def verify_admin(link):
    check(send(link, [0x00, 0x20, 0x00, 0x83, len(ADMIN_PIN), *ADMIN_PIN]), "VERIFY")


def put(link, value):
    # extended length: 00, two bytes of Lc
    length = len(value).to_bytes(2, "big")
    return send(link, [0x00, 0xDA, *DO, 0x00, *length, *value])


def get():
    """The object, read over a fresh connection without any PIN."""
    link = connect()
    value = check(send(link, [0x00, 0xCA, *DO, 0x00, 0x00, 0x00]), "GET DATA")
    link.disconnect()
    return value


def write(paths):
    packed = b""
    for path in paths:
        item = pathlib.Path(path).read_bytes()
        packed += len(item).to_bytes(2, "big") + item
    link = connect()
    verify_admin(link)
    check(put(link, packed), f"PUT DATA of {len(packed)} bytes")
    link.disconnect()
    assert get() == packed, "the card returned different bytes"
    print(f"stored {len(paths)} objects in {len(packed)} of {MAX_LEN} bytes")


def read(directory):
    packed, i = get(), 0
    while packed:
        n = int.from_bytes(packed[:2], "big")
        item, packed = packed[2 : 2 + n], packed[2 + n :]
        assert len(item) == n, "truncated object"
        pathlib.Path(directory, str(i)).write_bytes(item)
        i += 1
    print(f"read {i} objects without a PIN")


def write_once(value, admin):
    """One PUT DATA on a fresh connection; returns the status."""
    link = connect()
    if admin:
        verify_admin(link)
    _, sw = put(link, value)
    link.disconnect()
    return sw


def limits():
    before = get()
    sw = write_once(b"no PIN", admin=False)
    assert sw == 0x6982, f"a write without the admin PIN answered {sw:04x}"
    assert get() == before
    full = os.urandom(MAX_LEN)
    assert write_once(full, admin=True) == 0x9000, "the maximum did not fit"
    over = write_once(os.urandom(MAX_LEN + 1), admin=True)
    assert over != 0x9000, "a write over the limit was accepted"
    assert get() == full, "a refused write changed the object"
    assert write_once(before, admin=True) == 0x9000
    print(f"write needs the admin PIN; {MAX_LEN} bytes fit, one more is {over:04x}")


if __name__ == "__main__":
    command, *rest = sys.argv[1:]
    if command == "write":
        write(rest)
    elif command == "read":
        read(*rest)
    else:
        limits()
