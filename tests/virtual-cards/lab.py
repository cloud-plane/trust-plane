# SPDX-License-Identifier: Apache-2.0
"""A lab directory for the scenarios: virtual cards and one ceremony directory."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CARD = [sys.executable, "-I", str(REPO / "lab" / "card")]
CUSTODIANS = [f"t0-{i}" for i in range(1, 4)]
SERIAL = {name: str(0xC0FFEE00 + i) for i, name in enumerate(CUSTODIANS, 1)}
# the object the tool derives for each CA's share
OBJECT = {"root": "5fc10d", "dev-transport": "5fc10e", "dev-admin": "5fc111", "stage-transport": "5fc10f"}
HOOK = "TRUST_OPS_SIMULATED_ROOT_OK"

CA_NAMES = {"organization": "Example Corp", "unit": "Platform Security", "country": "DE"}
TRANSPORT_NAMES = {"dns_names": ["bao-1.example.test"], "ip_ranges": ["10.0.0.0/24"]}
INTERMEDIATES = {
    "pki-infra": {"dns_names": ["trust-node-01", "spire-server"]},
    "pki-spire": {"trust_domain": "example.test"},
}


def holders():
    return {"threshold": 2, "holders": [{"name": n} for n in CUSTODIANS]}


def extend(manifest):
    """The lab's manifest, with everything some scenario needs."""
    manifest["ca_names"] = dict(CA_NAMES)
    dev = manifest["envs"]["dev"]
    # the ceremony machine's threshold is the shipped tool's floor; a dev build
    # takes less, and fewer cards make a faster run
    for ca in (manifest["root"], dev["transport"]):
        ca["threshold"] = holders()["threshold"]
    dev["transport_names"] = dict(TRANSPORT_NAMES)
    dev["intermediates"] = dict(INTERMEDIATES)
    dev["admin"] = holders()
    manifest["envs"]["stage"] = {"transport": holders()}


def openssl(*args, cwd=None, check=True):
    done = subprocess.run(["openssl", *map(str, args)], cwd=cwd, capture_output=True, text=True)
    if check:
        assert done.returncode == 0, f"openssl {args}: {done.stderr}"
    return done


def request(directory, name, cn, prefix=""):
    """A P-384 key `<name>.key` and its request `<name>.csr`."""
    openssl(
        "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-sha384",
        "-subj", f"{prefix}/CN={cn}", "-keyout", f"{name}.key", "-out", f"{name}.csr", cwd=directory,
    )  # fmt: skip
    return Path(directory) / f"{name}.csr"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def plain(text):
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


class Result:
    def __init__(self, done):
        self.ok = done.returncode == 0
        self.output = plain(done.stdout + done.stderr)

    def __str__(self):
        lines = self.output.splitlines()
        errors = [line for line in lines if "ERROR" in line or line.startswith("card:")]
        return "\n".join(errors[-3:] or lines[-8:])


def expect(result, succeeded, *says):
    if result.ok != succeeded:  # the summary below cuts an error of many lines
        print(f"     full output:\n{result.output}", flush=True)
    assert result.ok == succeeded, f"succeeded={result.ok}: {result}"
    for pattern in says:
        assert re.search(pattern, result.output), f"no {pattern!r} in: {result}"
    return result


class Lab:
    """A lab directory, fresh or a copy of another."""

    def __init__(self, tool, base=None):
        self.tool = tool
        self.home = Path(tempfile.mkdtemp(prefix="vcard-"))
        if base:
            shutil.copytree(base.home, self.home, dirs_exist_ok=True)
        self.state = self.home / "state"
        self.ceremony = self.state / "ceremony"
        self.cards = self.state / "cards"
        self.env = dict(os.environ, TRUST_LAB_DIR=str(self.home))

    def card(self, *args, check=True):
        return subprocess.run([*CARD, *args], env=self.env, check=check, capture_output=True, text=True)

    # the manifest and the ceremony directory

    def manifest(self, change=None, directory=None):
        """Write the manifest, as `change` leaves it."""
        directory = directory or self.ceremony
        subprocess.run(
            ["bash", REPO / "lab/ceremony/manifest.sh", self.state / "public", directory],
            check=True, stdout=subprocess.DEVNULL,
        )  # fmt: skip
        path = directory / "tier0.json"
        manifest = json.loads(path.read_text())
        extend(manifest)
        if change:
            change(manifest)
        path.write_text(json.dumps(manifest, indent=2) + "\n")

    def edit_manifest(self, change, directory=None):
        path = (directory or self.ceremony) / "tier0.json"
        manifest = json.loads(path.read_text())
        change(manifest)
        path.write_text(json.dumps(manifest, indent=2) + "\n")

    def fresh(self, change=None):
        """An empty ceremony directory beside the saved one."""
        directory = Path(tempfile.mkdtemp(prefix="fresh-", dir=self.home))
        self.manifest(change, directory)
        return directory

    # running the tool

    def command(self, args, ceremony=None, pin=None, actor="officer", degraded=True):
        directory = ceremony or self.ceremony
        command = [self.tool, *map(str, args), "--ceremony-dir", str(directory)]
        command += ["--manifest-sha256", pin or sha256(directory / "tier0.json")]
        command += ["--degraded"] if degraded else []
        return command + (["--actor", actor] if actor else [])

    def environment(self, hook, extra):
        env = dict(self.env, **(extra or {}))
        env.pop(HOOK, None)
        return dict(env, **({HOOK: "1"} if hook else {}))

    def run(self, *args, hook=True, env=None, wrap=(), **options):
        """The tool, with the virtual cards swapped as it asks."""
        done = subprocess.run(
            [*CARD, "run", *wrap, *self.command(args, **options)], env=self.environment(hook, env),
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=250,
        )  # fmt: skip
        return Result(done)

    def offline(self, *args, hook=True, **options):
        """The tool with no card in the reader: asking for one would hang."""
        done = subprocess.run(
            self.command(args, **options), env=self.environment(hook, None),
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
        )  # fmt: skip
        return Result(done)

    def verify(self, *extra, pin=None):
        directory = self.ceremony
        done = subprocess.run(
            [self.tool, "verify", "--ceremony-dir", directory, "--manifest-sha256",
             pin or sha256(directory / "tier0.json"), *extra],
            env=self.environment(False, None), capture_output=True, text=True, timeout=60,
        )  # fmt: skip
        return Result(done)

    # tickets and certificates

    def ticket(self, name, csr, **fields):
        """A ticket; by default the root signing the dev transport CA."""
        ticket = {
            "id": name, "ca": "root", "env": "dev", "csr_sha256": sha256(csr), "profile": "sub-ca",
            "subject_cn": "trust-lab dev-transport CA", "san": [], "ttl_days": 365, "for_ca": "dev-transport",
        }  # fmt: skip
        ticket.update(fields)
        if ticket["profile"] != "sub-ca" and "for_ca" not in fields:
            del ticket["for_ca"]
        path = self.home / f"{name}.ticket.json"
        path.write_text(json.dumps(ticket, indent=2))
        return path

    def node_ticket(self, name, csr, **fields):
        node = dict(ca="dev-transport", profile="node", subject_cn="bao-1",
                    san=["bao-1.example.test", "10.0.0.1"], ttl_days=90)  # fmt: skip
        return self.ticket(name, csr, **node | fields)

    def sign_args(self, ca, csr, ticket, env=None, **paths):
        args = ["ca", "sign", "--ca", ca, "--csr", csr, "--ticket", ticket]
        args += ["--env", env] if env else []
        for option, path in paths.items():
            args += [f"--{option.replace('_', '-')}", path]
        return args

    @property
    def transport_csr(self):
        return self.ceremony / "ca/dev-transport/ca.csr.pem"

    def issued(self, ticket_id, name="cert.crt.pem"):
        return self.ceremony / "issued" / ticket_id / name

    def logs(self, containing=""):
        """The audit logs as one text, or only the runs that contain something."""
        texts = [p.read_text() for p in sorted((self.ceremony / "audit").glob("*.jsonl"))]
        return "".join(t for t in texts if containing in t)
