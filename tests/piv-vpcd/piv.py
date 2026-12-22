# SPDX-License-Identifier: Apache-2.0
"""Share objects in the PIV retired certificate objects 5FC10D and following.

    piv.py set-key             replace the factory 3DES management key by AES-256
    piv.py write FILE...       one file per object, from 5FC10D up
    piv.py read DIR COUNT      read the objects, without any PIN, into DIR/0, ...
    piv.py limits              write gating, and the largest object taken
"""

import os
import pathlib
import sys

from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from smartcard.scard import SCARD_RESET_CARD
from smartcard.System import readers

# the application id without its version, as SP 800-73 requires a card to take
# it; Nitrokey's applet refuses the bare five-byte prefix
AID = [0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00]
FACTORY_KEY = bytes.fromhex("0102030405060708" * 3)
# the key the test sets; piv-probe and the VM test pass the same one
KEY = bytes.fromhex("5a" * 32)
TDES, AES256 = 0x03, 0x0C
FIRST = 0x5FC10D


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


def connect():
    """A connection with PIV selected and nothing verified."""
    link = readers()[0].createConnection()
    link.connect(disposition=SCARD_RESET_CARD)
    check(send(link, [0x00, 0xA4, 0x04, 0x00, len(AID), *AID]), "SELECT PIV")
    return link


def extended(link, header, data):
    return send(link, [*header, 0x00, *len(data).to_bytes(2, "big"), *data])


def block_cipher(alg, key):
    algorithm = TripleDES(key) if alg == TDES else algorithms.AES(key)
    return Cipher(algorithm, modes.ECB())


def authenticate(link, alg, key):
    """Mutual authentication with the management key (SP 800-73-4)."""
    reply = check(
        send(link, [0x00, 0x87, alg, 0x9B, 0x04, 0x7C, 0x02, 0x80, 0x00]),
        "witness",
    )
    size = 8 if alg == TDES else 16
    witness = reply[4 : 4 + size]
    opened = block_cipher(alg, key).decryptor().update(witness)
    challenge = os.urandom(size)
    body = bytes([0x80, size]) + opened + bytes([0x81, size]) + challenge
    data = bytes([0x7C, len(body)]) + body
    reply = check(send(link, [0x00, 0x87, alg, 0x9B, len(data), *data]), "response")
    expected = block_cipher(alg, key).encryptor().update(challenge)
    assert reply[4 : 4 + size] == expected, "the card did not prove the key"


def tag(object_id):
    return bytes([0x5C, 0x03]) + object_id.to_bytes(3, "big")


def ber(length):
    if length < 0x80:
        return bytes([length])
    size = (length.bit_length() + 7) // 8
    return bytes([0x80 | size]) + length.to_bytes(size, "big")


def put(link, object_id, value):
    data = tag(object_id) + b"\x53" + ber(len(value)) + value
    return extended(link, [0x00, 0xDB, 0x3F, 0xFF], data)[1]


def get(object_id):
    """The object's content, over a fresh connection without PIN or key."""
    link = connect()
    apdu = [0x00, 0xCB, 0x3F, 0xFF, 0x05, *tag(object_id), 0x00]
    reply, sw = send(link, apdu)
    link.disconnect()
    if sw != 0x9000:
        return None
    assert reply[0] == 0x53, "not a 53 template"
    start = 2 if reply[1] < 0x80 else 2 + (reply[1] & 0x7F)
    return reply[start:]


def write_once(object_id, value, key=True):
    link = connect()
    if key:
        authenticate(link, AES256, KEY)
    sw = put(link, object_id, value)
    link.disconnect()
    return sw


def set_key():
    link = connect()
    authenticate(link, TDES, FACTORY_KEY)
    # the Yubico SET MANAGEMENT KEY extension, no touch
    data = [AES256, 0x9B, len(KEY), *KEY]
    check(send(link, [0x00, 0xFF, 0xFF, 0xFF, len(data), *data]), "SET MANAGEMENT KEY")
    link.disconnect()
    print("management key is AES-256 now")


def write(paths):
    for i, path in enumerate(paths):
        value = pathlib.Path(path).read_bytes()
        sw = write_once(FIRST + i, value)
        assert sw == 0x9000, f"{FIRST + i:06x}: status {sw:04x}"
        assert get(FIRST + i) == value, f"{FIRST + i:06x}: different bytes"
    print(f"stored {len(paths)} objects from {FIRST:06x}")


def read(directory, count):
    for i in range(int(count)):
        pathlib.Path(directory, str(i)).write_bytes(get(FIRST + i))
    print(f"read {count} objects without a PIN")


def limits():
    spare = FIRST + 19  # 5FC120, the last retired certificate object
    sw = write_once(spare, b"no key", key=False)
    assert sw == 0x6982, f"a write without the management key answered {sw:04x}"
    assert get(spare) is None
    # the sizes of interest: an RSA-4096 share, a YubiKey object's maximum
    taken = 0
    for size in (800, 1905, 3052):
        value = os.urandom(size)
        if write_once(spare, value) == 0x9000 and get(spare) == value:
            taken = size
    assert taken >= 800, "an RSA-4096 share would not fit"
    write_once(spare, b"")
    print(f"write needs the management key; objects of {taken} bytes are taken")


if __name__ == "__main__":
    command, *rest = sys.argv[1:]
    if command == "set-key":
        set_key()
    elif command == "write":
        write(rest)
    elif command == "read":
        read(*rest)
    else:
        limits()
