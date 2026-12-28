# SPDX-License-Identifier: Apache-2.0
"""Provision a virtual card with gpg, answering each prompt by its name.

`gpg --card-edit` asks for the PIN a varying number of times, so a fixed list
of input lines does not work.
"""

import subprocess
import sys

ADMIN_PIN = "12345678"
USER_PIN = "123456"


def card_edit(commands, answers=None):
    """Run `gpg --card-edit`, typing `commands` at its menu."""
    menu = list(commands) + ["quit"]
    answers = dict(answers or {})
    proc = subprocess.Popen(
        ["gpg", "--no-tty", "--pinentry-mode", "loopback", "--command-fd", "0",
         "--status-fd", "1", "--card-edit"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    pins = []
    errors = []
    for line in proc.stdout:
        words = line.split()
        if not words or words[0] != "[GNUPG:]":
            continue
        status, rest = words[1], words[2:]
        if status in ("ERROR", "FAILURE"):
            errors.append(line.strip())
        if status not in ("GET_LINE", "GET_BOOL", "GET_HIDDEN"):
            continue
        name = rest[0]
        if name == "cardedit.prompt":
            reply = menu.pop(0)
            # The prompts do not say which PIN they want. key-attr and uif
            # ask only for the admin PIN; generate asks for it once, first
            # (to turn off the forced signature PIN), then for the user PIN.
            if reply.startswith(("key-attr", "uif")):
                pins = [ADMIN_PIN]
            else:
                pins = [ADMIN_PIN, USER_PIN]
        elif status == "GET_HIDDEN":
            reply = pins.pop(0) if len(pins) > 1 else pins[0]
        else:
            reply = answers[name]
            reply = reply.pop(0) if isinstance(reply, list) else reply
        proc.stdin.write(reply + "\n")
        proc.stdin.flush()
    proc.wait()
    if errors or proc.returncode:
        raise SystemExit(f"gpg --card-edit {commands}: {errors} exit {proc.returncode}")


def main(name="Holder One", email="holder@example.test"):
    # Curve25519 for all three slots: "ECC", then "Curve 25519", per slot
    card_edit(["admin", "key-attr"], {
        "cardedit.genkeys.algo": "2",
        "keygen.curve": "1",
    })
    card_edit(["admin", "generate"], {
        "cardedit.genkeys.backup_enc": "n",
        "cardedit.genkeys.replace_keys": "y",
        "keygen.valid": "0",
        "keygen.valid.okay": "y",
        "keygen.name": name,
        "keygen.email": email,
        "keygen.comment": "",
    })
    card_edit(["admin", "uif 2 on"])


if __name__ == "__main__":
    main(*sys.argv[1:])
