# SPDX-License-Identifier: Apache-2.0
"""Run a command on a terminal of its own and type the secrets it asks for.

The ceremony tool reads the management key and the PIN from `/dev/tty` only, so
a pipe cannot answer it. The answers come from MGMT_KEY and PIN. With CARD_CMD
set, cards are also inserted and removed as the tool asks.

    answer.py COMMAND [ARG...]
"""

import os
import pty
import re
import subprocess
import sys

# a request names one card, or lists the holders whose card would do
INSERT = re.compile(rb"insert (?:your|the) YubiKey[^\n]*?card (\d+)[^\n]*\n")
REMOVE = re.compile(rb"remove card \d+ from the reader[^\n]*\n")


def main():
    answers = {
        b"PIV management key of card": os.environ.get("MGMT_KEY", ""),
        b"OpenPGP PIN of card": os.environ.get("PIN", ""),
    }
    pid, terminal = pty.fork()
    if pid == 0:
        os.execvp(sys.argv[1], sys.argv[1:])
    unanswered = b""
    while True:
        try:
            chunk = os.read(terminal, 4096)
        except OSError:  # the command closed the terminal
            break
        if not chunk:
            break
        sys.stdout.buffer.write(chunk)
        sys.stdout.flush()
        unanswered += chunk
        if card := os.environ.get("CARD_CMD"):
            for pattern, verb in ((INSERT, "insert"), (REMOVE, "remove")):
                while found := pattern.search(unanswered):
                    subprocess.run(
                        [card, verb, *(g.decode() for g in found.groups())],
                        check=True,
                        stdout=subprocess.DEVNULL,
                    )
                    unanswered = unanswered[found.end() :]
        for prompt, reply in answers.items():
            start = unanswered.find(prompt)
            end = unanswered.find(b": ", start)
            if start >= 0 and end >= 0:
                os.write(terminal, reply.encode() + b"\n")
                unanswered = unanswered[end + 2 :]
    _, status = os.waitpid(pid, 0)
    sys.exit(os.waitstatus_to_exitcode(status))


if __name__ == "__main__":
    main()
