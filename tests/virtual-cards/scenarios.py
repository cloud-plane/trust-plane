#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Ceremony behaviour on virtual cards (design 4.1, 4.3, 12.7).

A virtual card is one file, so one ceremony is run once and saved, and each
scenario starts from a copy of it. `offline.py` holds what needs no card after
that.

    scenarios.py TOOL_BINARY [NAME...]

Needs `pcscd` with `vpcd`, `gpg`, `openssl` and `pyscard` (LAB_CARD_PYTHON).
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from lab import (  # noqa: E402
    CA_NAMES, CUSTODIANS, OBJECT, REPO, SERIAL, Lab, expect, openssl, request, sha256,
)  # fmt: skip
from offline import CHECKS, subject, x509  # noqa: E402

WRONG_PIN = """
import sys
from smartcard.System import readers
link = next(r for r in readers() if str(r).startswith("Virtual PCD 00 00")).createConnection()
link.connect()
link.transmit([0, 0xA4, 4, 0, 6, 0xD2, 0x76, 0, 1, 0x24, 1])
for _ in range(int(sys.argv[1])):
    link.transmit([0, 0x20, 0, 0x82, 6, *b"000000"])
"""
CHANGE_PIN = """
from smartcard.System import readers
link = next(r for r in readers() if str(r).startswith("Virtual PCD 00 00")).createConnection()
link.connect()
link.transmit([0, 0xA4, 4, 0, 6, 0xD2, 0x76, 0, 1, 0x24, 1])
assert link.transmit([0, 0x24, 0, 0x81, 12, *b"123456654321"])[1:] == (0x90, 0)
"""
EDIT = "import sys; sys.path.insert(0, sys.argv[1]); import provision; provision.card_edit(['admin', sys.argv[2]])"


def on_card(lab, name, script, *args):
    lab.card("insert", name)
    subprocess.run([os.environ["LAB_CARD_PYTHON"], "-I", "-c", script, *args], check=True)
    lab.card("remove")


def touch(lab, name, setting):
    """Set the touch policy of a virtual card's decryption key."""
    lab.card("insert", name)
    with tempfile.TemporaryDirectory() as home:
        Path(home, "scdaemon.conf").write_text("disable-ccid\n")
        env = dict(lab.env, GNUPGHOME=home)
        status = subprocess.run(["gpg", "--card-status"], env=env, capture_output=True, text=True)
        assert status.returncode == 0, f"gpg --card-status on {name}: {status.stderr}"
        command = [sys.executable, "-I", "-c", EDIT, REPO / "lab/ceremony", f"uif 2 {setting}"]
        subprocess.run(command, env=env, check=True)
        subprocess.run(["gpgconf", "--kill", "all"], env=env, check=True)
    lab.card("remove")


def init(lab, ca, env=None, *extra, **options):
    args = ["ca", "init", "--ca", ca, *(["--env", env] if env else []), *extra]
    return lab.run(*args, **options)


def base(tool):
    """The ceremony every other scenario starts from. The root's steps run
    without the test hook: a dev build may make and use the root it marks."""
    lab = Lab(tool)
    lab.card("new", *CUSTODIANS)
    lab.manifest()
    # the first holder's card asks for a touch that cannot be switched off
    touch(lab, "t0-1", "permanent")
    expect(init(lab, "root", None, hook=False), True)
    keep_wrapped_shares(lab)
    expect(init(lab, "transport", "dev"), True)
    ticket = lab.ticket("base", lab.transport_csr)
    expect(lab.run(*lab.sign_args("root", lab.transport_csr, ticket), hook=False), True)
    csr = request(lab.home, "node-bao-1", "bao-1")
    ticket = lab.node_ticket("node-bao-1", csr)
    expect(lab.run(*lab.sign_args("transport", csr, ticket, env="dev")), True)
    lab.card("remove")
    return lab


def keep_wrapped_shares(lab):
    """Copies of the root's wrapped shares off the cards, for the checks that
    need no card. Read in a ceremony directory of their own, so that the saved
    one records the ceremony alone."""
    aside = lab.fresh()
    (lab.home / "shares/root").mkdir(parents=True)
    for name in CUSTODIANS:
        out = lab.home / f"{name}.object"
        expect(card(lab, "read", name, OBJECT["root"], "--out", out, ceremony=aside), True)
        # the object is the share's tag line, then the share
        (lab.home / f"shares/root/{name}.share.pgp").write_bytes(out.read_bytes().split(b"\n", 1)[1])


def signs_transport(lab, name):
    """Sign the transport CA's request again, as if it had no certificate."""
    (lab.ceremony / "ca/dev-transport/ca.crt.pem").unlink(missing_ok=True)
    ticket = lab.ticket(name, lab.transport_csr)
    return lab.run(*lab.sign_args("root", lab.transport_csr, ticket))


def card(lab, verb, name, obj=None, *extra, **options):
    args = ["card", verb, "--env", "dev", "--serial", SERIAL[name], *(["--object", obj] if obj else []), *extra]
    return lab.run(*args, **options)


def line(result, obj):
    return next(l for l in result.output.splitlines() if l.startswith(obj))


# the ceremony


def a_rerun_replaces_shares_only_when_told_and_the_old_ones_are_stale(lab):
    record = json.loads((lab.ceremony / "ca/root/ca-record.json").read_text())
    old_card = lab.home / "old.card"
    shutil.copy(lab.cards / "t0-1.card", old_card)
    shutil.rmtree(lab.ceremony / "ca")
    shutil.rmtree(lab.ceremony / "issued")
    expect(init(lab, "root"), False, "already holds a trust-ops share of root", "--replace")
    assert not (lab.ceremony / "ca").exists(), "nothing written"
    expect(init(lab, "root", None, "--replace"), True)
    new = json.loads((lab.ceremony / "ca/root/ca-record.json").read_text())
    assert new["set_id"] != record["set_id"], "a new generation"
    replaced = record["holders"][2]["artifact_sha256"]
    assert f'"replaced_sha256":"{replaced}"' in lab.logs(), "the log names what was replaced"
    expect(init(lab, "transport", "dev", "--replace"), True)
    shutil.copy(old_card, lab.cards / "t0-1.card")
    expect(signs_transport(lab, "stale"), False, "t0-1", "generation")
    assert not lab.issued("stale").exists()


def a_card_without_touch_stops_the_ceremony(lab):
    touch(lab, "t0-2", "off")
    fresh = lab.fresh()
    expect(init(lab, "root", None, "--replace", ceremony=fresh), False, "t0-2", "touch policy is off")
    assert not (fresh / "ca").exists()


def a_card_short_of_pin_tries_stops_the_ceremony(lab):
    on_card(lab, "t0-2", WRONG_PIN, "1")
    fresh = lab.fresh()
    expect(init(lab, "root", None, "--replace", ceremony=fresh), False, "2 PIN tries left")
    assert not (fresh / "ca").exists()


def foreign_data_on_a_card_stops_the_ceremony_until_it_has_its_own_flag(lab):
    junk = lab.home / "junk"
    junk.write_bytes(b"someone else's certificate")
    fresh = lab.fresh()
    expect(card(lab, "write", "t0-2", OBJECT["stage-transport"], "--file", junk), True)
    expect(init(lab, "transport", "stage", ceremony=fresh), False, "not a trust-ops share", "--replace-foreign")
    expect(init(lab, "transport", "stage", "--replace", ceremony=fresh), False)
    out = lab.home / "read"
    expect(card(lab, "read", "t0-2", OBJECT["stage-transport"], "--out", out), True)
    assert out.read_bytes() == junk.read_bytes(), "left alone"
    assert not (fresh / "ca").exists()
    expect(init(lab, "transport", "stage", "--replace-foreign", ceremony=fresh), True)


def a_failed_gpg_or_an_rsa_holder_leaves_no_card_written(lab):
    garbled = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nbroken\n-----END PGP PUBLIC KEY BLOCK-----\n"
    fresh = lab.fresh(lambda m: m["custodians"][2].update(public_key_armor=garbled))
    expect(init(lab, "transport", "stage", ceremony=fresh), False, "t0-3")
    log = "".join(p.read_text() for p in (fresh / "audit").glob("*.jsonl"))
    assert '"action":"ca_init"' in log and '"outcome":"failed"' in log, "the failure is audited"

    home = lab.home / "rsa"
    home.mkdir(mode=0o700)
    gpg = ["gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]
    subprocess.run([*gpg, "--quick-generate-key", "rsa <rsa@example.test>", "rsa3072", "cert,encr", "0"],
                   check=True, capture_output=True)  # fmt: skip
    listing = subprocess.run([*gpg, "--with-colons", "--list-keys"], check=True, capture_output=True, text=True).stdout
    fingerprint = next(l.split(":")[9] for l in listing.splitlines() if l.startswith("fpr:"))
    armor = subprocess.run([*gpg, "--armor", "--export"], check=True, capture_output=True, text=True).stdout
    subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], check=True)
    rsa = lab.fresh(lambda m: m["custodians"][2].update(fingerprint=fingerprint, public_key_armor=armor))
    expect(init(lab, "transport", "stage", ceremony=rsa), False, "t0-3")
    for name in CUSTODIANS:
        listed = expect(card(lab, "list", name), True)
        assert line(listed, OBJECT["stage-transport"]).endswith("empty"), listed.output
    assert not (fresh / "ca").exists() and not (rsa / "ca").exists()


def dev_cas_take_the_default_policy_and_the_root_keeps_its_own(lab):
    # t0-1's touch is permanent; the others are weakened
    for name in CUSTODIANS[1:]:
        touch(lab, name, "off")
        on_card(lab, name, WRONG_PIN, "2")
    fresh = lab.fresh(lambda m: m["envs"]["dev"].pop("card_policy"))
    expect(init(lab, "admin", "dev", ceremony=fresh), True)
    expect(init(lab, "root", None, "--replace", ceremony=fresh), False, "touch policy is off")


def the_root_needs_no_dev_env(lab):
    def stage_only(manifest):
        manifest["envs"] = {"stage": manifest["envs"]["stage"]}

    fresh = lab.fresh(stage_only)
    export = fresh / "tier1/lab.json"
    export.write_text(json.dumps(json.loads(export.read_text()) | {"env": "stage"}))
    expect(init(lab, "root", None, "--replace", ceremony=fresh), True)
    lab.ceremony = fresh
    expect(lab.verify(), True)


def the_first_ceremony_runs_before_any_operator_exists(lab):
    fresh = lab.fresh()
    (fresh / "tier1/lab.json").unlink()
    # a dev build's `--degraded` run may leave the exports out
    expect(init(lab, "root", None, "--replace", ceremony=fresh, degraded=False), False, "no Tier 1 exports")
    first = init(lab, "root", None, "--replace", "--no-tier1-exports", ceremony=fresh)
    expect(first, True)
    lab.ceremony = fresh
    expect(lab.verify(), False, "holds no export")
    expect(lab.verify("--no-tier1-exports"), True)


# signing


def any_two_holders_can_sign(lab):
    for name in CUSTODIANS[:1]:
        (lab.cards / f"{name}.card").unlink()
    expect(signs_transport(lab, "two"), True)


def a_weak_card_outside_the_quorum_is_never_touched(lab):
    touch(lab, "t0-3", "off")
    before = set((lab.ceremony / "audit").glob("*.jsonl"))
    expect(signs_transport(lab, "outside"), True)
    log = "".join(p.read_text() for p in set((lab.ceremony / "audit").glob("*.jsonl")) - before)
    assert log.count('"action":"card_read"') == 2 and SERIAL["t0-3"] not in log, log


def a_weak_card_in_the_quorum_stops_the_signing(lab):
    touch(lab, "t0-2", "off")
    expect(signs_transport(lab, "weak"), False, "touch policy is off")
    assert not lab.issued("weak").exists()


def a_wrong_pin_stops_the_signing(lab):
    on_card(lab, "t0-1", CHANGE_PIN)
    expect(signs_transport(lab, "pin"), False, "decryption failed")
    assert not lab.issued("pin").exists()


def a_tampered_share_is_refused(lab):
    out = lab.home / "share"
    expect(card(lab, "read", "t0-2", OBJECT["root"], "--out", out), True)
    share = bytearray(out.read_bytes())
    share[-1] ^= 1
    out.write_bytes(share)
    expect(card(lab, "write", "t0-2", OBJECT["root"], "--file", out, "--replace"), True)
    expect(signs_transport(lab, "tampered"), False, "not the one the record names")
    assert not lab.issued("tampered").exists()


def a_record_changed_after_ca_init_is_refused(lab):
    path = lab.ceremony / "ca/root/ca-record.json"
    record = json.loads(path.read_text())
    path.write_text(json.dumps(record | {"set_id": "11" * 16}))
    expect(signs_transport(lab, "forged"), False, "not the record ca init wrote")


# card commands


def a_file_is_written_attested_and_read_back(lab):
    obj, payload, file = "5fc115", b"wrapped share bytes \x00\x01\x02", lab.home / "payload"
    file.write_bytes(payload)
    digest = sha256(file)
    expect(card(lab, "write", "t0-1", obj, "--file", file), True, digest)
    expect(card(lab, "attest", "t0-1", obj, "--expect-sha256", digest), True, digest)
    expect(card(lab, "attest", "t0-1", obj, "--expect-sha256", "0" * 64), False, "not the expected value")
    out = lab.home / "read"
    expect(card(lab, "read", "t0-1", obj, "--out", out), True)
    assert out.read_bytes() == payload
    expect(card(lab, "read", "t0-1", obj, "--out", out), False)
    assert out.read_bytes() == payload, "an existing output is not overwritten"
    expect(card(lab, "read", "t0-1", "5fc116", "--out", lab.home / "none"), False)
    log = lab.logs()
    assert digest in log and "card_write" in log and "card_read" in log and "wrapped share" not in log
    # what the card holds is the share's tag line, then the share
    expect(card(lab, "read", "t0-1", OBJECT["root"], "--out", lab.home / "root"), True)
    tag, share = (lab.home / "root").read_bytes().split(b"\n", 1)
    assert tag.startswith(b"trust-ops share v1 ca=root set="), tag
    assert share == (lab.home / "shares/root/t0-1.share.pgp").read_bytes()


def data_on_a_card_is_replaced_and_cleared_only_when_told(lab):
    obj = "5fc115"
    one, two = lab.home / "one", lab.home / "two"
    one.write_bytes(b"first")
    two.write_bytes(b"second")
    expect(card(lab, "write", "t0-1", obj, "--file", one), True)
    expect(card(lab, "write", "t0-1", obj, "--file", two), False, "not a trust-ops share", "--replace-foreign")
    expect(card(lab, "write", "t0-1", obj, "--file", two, "--replace"), False)
    expect(card(lab, "write", "t0-1", obj, "--file", two, "--replace-foreign"), True)
    assert f'"replaced_sha256":"{sha256(one)}"' in lab.logs()
    expect(card(lab, "clear", "t0-1", obj), False, "--replace-foreign")
    expect(card(lab, "clear", "t0-1", obj, "--replace-foreign"), True, sha256(two))
    assert f'"replaced_sha256":"{sha256(two)}"' in lab.logs("card_clear") and "second" not in lab.logs()
    expect(card(lab, "clear", "t0-1", obj), True, "already empty")

    one.write_bytes(b"trust-ops share v1 ca=root set=00ff\nfirst")
    two.write_bytes(b"trust-ops share v1 ca=root set=00ee\nsecond")
    expect(card(lab, "write", "t0-1", obj, "--file", one), True)
    refusal = expect(card(lab, "write", "t0-1", obj, "--file", two), False,
                     r"trust-ops share of root \(generation 00ff\)", "--replace")  # fmt: skip
    assert "--replace-foreign" not in refusal.output
    expect(card(lab, "write", "t0-1", obj, "--file", two, "--replace"), True)

    refusal = expect(card(lab, "clear", "t0-2", OBJECT["root"]), False, "--replace")
    assert "--replace-foreign" not in refusal.output
    expect(card(lab, "clear", "t0-2", OBJECT["root"], "--replace"), True)
    listed = expect(card(lab, "list", "t0-2"), True)
    assert line(listed, OBJECT["root"]).endswith("empty"), listed.output
    expect(card(lab, "list", "t0-1"), True, "trust-ops share of root")


def list_tells_what_each_object_holds(lab):
    listed = expect(card(lab, "list", "t0-3"), True, rf"card {SERIAL['t0-3']} \(t0-3\): touch on, 3 PIN tries left")
    for label, obj in OBJECT.items():
        assert label in line(listed, obj), listed.output
    assert line(listed, OBJECT["dev-admin"]).endswith("empty")
    assert '"action":"card_list"' in lab.logs() and '"objects":4' in lab.logs()
    foreign, share = lab.home / "foreign", lab.home / "share"
    foreign.write_bytes(b"someone else's data")
    expect(card(lab, "write", "t0-3", "5fc115", "--file", foreign), True)
    expect(card(lab, "read", "t0-3", OBJECT["dev-transport"], "--out", share), True)
    expect(card(lab, "write", "t0-3", OBJECT["root"], "--file", share, "--replace"), True)
    listed = expect(card(lab, "list", "t0-3", None, "--also", "5fc115", "--also", "5FC115"), True)
    assert "trust-ops share of dev-transport, generation" in line(listed, OBJECT["dev-transport"])
    assert "WRONG CA: this object is for root" in line(listed, OBJECT["root"]), listed.output
    assert "data that is not a trust-ops share, 19 bytes" in line(listed, "5fc115")
    assert sum(1 for l in listed.output.splitlines() if l.startswith("5fc115")) == 1, "named twice, listed once"
    assert "someone else" not in lab.logs() and '"foreign":1' in lab.logs()


def list_and_attest_may_inspect_a_root_holders_card(lab):
    expect(card(lab, "list", "t0-1", hook=False), True, f"{OBJECT['root']}  root")
    expect(card(lab, "attest", "t0-1", OBJECT["root"], hook=False), True)
    # another object of the same card is not the root's
    result = card(lab, "read", "t0-1", OBJECT["dev-transport"], "--out", lab.home / "t", hook=False)
    assert "root CA" not in result.output, result.output
    touch(lab, "t0-3", "off")
    expect(card(lab, "list", "t0-3"), True, "touch off", "POLICY: card .*touch policy is off")


# more CAs


def an_admin_and_a_stage_ca_have_objects_of_their_own(lab):
    def override(manifest):
        manifest["envs"]["stage"]["transport"]["holders"][0]["piv_object"] = "5fc119"

    lab.edit_manifest(override)
    expect(init(lab, "admin", "dev"), True)
    assert (lab.ceremony / "ca/dev-admin/ca.csr.pem").exists()
    expect(init(lab, "transport", "stage"), True)
    listed = expect(card(lab, "list", "t0-1", None, "--also", "5fc119"), True)
    assert "stage-transport" in line(listed, "5fc119"), listed.output
    for label in ("root", "dev-transport", "dev-admin"):
        assert f"trust-ops share of {label}" in line(listed, OBJECT[label]), listed.output
    record = json.loads((lab.ceremony / "ca/stage-transport/ca-record.json").read_text())
    assert [h["piv_object"] for h in record["holders"][:2]] == ["5fc119", OBJECT["stage-transport"]]

    csr = lab.ceremony / "ca/dev-admin/ca.csr.pem"
    ticket = lab.ticket("admin-ca", csr, for_ca="dev-admin", subject_cn="trust-lab dev-admin CA")
    expect(lab.run(*lab.sign_args("root", csr, ticket)), True)
    admin = lab.ceremony / "ca/dev-admin/ca.crt.pem"
    text = x509(admin, "-text")
    assert "Name Constraints: critical" in text and "DNS:invalid" in text, text
    operator = {"ca": "dev-admin", "profile": "operator", "ttl_days": 90}
    csr = request(lab.home, "operator", "jsmith")
    ticket = lab.ticket("operator", csr, subject_cn="jsmith", **operator)
    expect(lab.run(*lab.sign_args("admin", csr, ticket, env="dev")), True)
    root = lab.ceremony / "ca/root/ca.crt.pem"
    openssl("verify", "-CAfile", root, "-untrusted", admin, lab.issued("operator"))
    # a dotted name would read as a host name, which this CA may not certify
    csr = request(lab.home, "dotted", "j.smith")
    ticket = lab.ticket("dotted", csr, subject_cn="j.smith", **operator)
    expect(lab.offline(*lab.sign_args("admin", csr, ticket, env="dev")), False, "has no '.'")
    expect(lab.verify(), True)


def intermediates_certify_what_the_manifest_lists(lab):
    work = lab.home
    shutil.copy(lab.ceremony / "ca/root/ca.crt.pem", work / "root.crt")
    for mount in ("pki-infra", "pki-spire"):
        cn = f"trust-lab dev-{mount} CA"
        # a CA's request names what its certificate will, ca_names included
        csr = request(work, mount, cn, f"/C={CA_NAMES['country']}/O={CA_NAMES['organization']}/OU={CA_NAMES['unit']}")
        ticket = lab.ticket(f"int-{mount}", csr, profile="bao-intermediate", mount=mount, subject_cn=cn)
        expect(lab.run(*lab.sign_args("root", csr, ticket, env="dev")), True)
        shutil.copy(lab.issued(f"int-{mount}"), work / f"{mount}.crt")
    assert lab.issued("int-pki-infra", "chain.pem").read_text().count("BEGIN CERTIFICATE") == 2
    text = x509(work / "pki-infra.crt", "-text")
    assert "CA:TRUE, pathlen:0" in text and "Name Constraints: critical" in text, text

    def issue(name, issuer, extensions):
        request(work, name, "leaf")
        (work / f"{name}.ext").write_text(extensions + "\n")
        openssl("x509", "-req", "-sha384", "-days", "1", "-in", f"{name}.csr", "-CA", f"{issuer}.crt",
                "-CAkey", f"{issuer}.key", "-set_serial", "7", "-extfile", f"{name}.ext",
                "-out", f"{name}.crt", cwd=work)  # fmt: skip

    def verifies(leaf, *via):
        (work / "untrusted.pem").write_text("".join((work / f"{c}.crt").read_text() for c in via))
        args = ("verify", "-CAfile", "root.crt", "-untrusted", "untrusted.pem", f"{leaf}.crt")
        return openssl(*args, cwd=work, check=False).returncode == 0

    ca = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign"
    for name, san, allowed in (
        ("listed", "DNS:trust-node-01", True),
        ("listed2", "DNS:spire-server", True),
        ("unlisted", "DNS:trust-node-09", False),
        ("address", "DNS:trust-node-01,IP:10.0.0.1", False),
        ("address6", "DNS:trust-node-01,IP:::1", False),
        ("spiffe", "DNS:trust-node-01,URI:spiffe://example.test/x", False),
    ):
        issue(name, "pki-infra", f"subjectAltName={san}")
        assert verifies(name, "pki-infra") == allowed, san
    issue("below", "pki-infra", ca)
    issue("under-below", "below", "subjectAltName=DNS:trust-node-01")
    assert not verifies("under-below", "below", "pki-infra"), "no CA below it"
    issue("spire-ca", "pki-spire", ca)
    for name, san, allowed in (
        ("svid", "URI:spiffe://example.test/node", True),
        ("named", "URI:spiffe://example.test/db,DNS:db.example.test", True),
        ("foreign", "URI:spiffe://other.test/node", False),
        ("node-name", "DNS:trust-node-01", False),
        ("spire-address", "IP:10.0.0.1", False),
    ):
        issue(name, "spire-ca", f"subjectAltName={san}")
        assert verifies(name, "spire-ca", "pki-spire") == allowed, san
    expect(lab.verify(), True)


def the_transport_ca_certifies_the_nodes_and_nothing_else(lab):
    root = lab.ceremony / "ca/root/ca.crt.pem"
    transport = lab.issued("base")
    for name, san, allowed in (
        ("other-name", ["bao-9.example.test", "10.0.0.7"], False),
        ("other-address", ["bao-1.example.test", "10.0.1.7"], False),
        ("ipv6", ["bao-1.example.test", "::1"], False),
        ("listed", ["bao-1.example.test", "10.0.0.7"], True),
    ):
        csr = request(lab.home, name, "bao-1")
        ticket = lab.node_ticket(name, csr, san=san)
        args = lab.sign_args("transport", csr, ticket, env="dev")
        if allowed:
            expect(lab.run(*args), True)
            openssl("verify", "-CAfile", root, "-untrusted", transport, lab.issued(name))
        else:
            # refused before any card is asked for
            expect(lab.offline(*args), False, "does not permit the name")
            assert not (lab.ceremony / "issued" / name).exists(), san
    assert subject(lab.issued("listed")) == "CN=bao-1"


SCENARIOS = [
    a_rerun_replaces_shares_only_when_told_and_the_old_ones_are_stale,
    a_card_without_touch_stops_the_ceremony,
    a_card_short_of_pin_tries_stops_the_ceremony,
    foreign_data_on_a_card_stops_the_ceremony_until_it_has_its_own_flag,
    a_failed_gpg_or_an_rsa_holder_leaves_no_card_written,
    dev_cas_take_the_default_policy_and_the_root_keeps_its_own,
    the_root_needs_no_dev_env,
    the_first_ceremony_runs_before_any_operator_exists,
    any_two_holders_can_sign,
    a_weak_card_outside_the_quorum_is_never_touched,
    a_weak_card_in_the_quorum_stops_the_signing,
    a_wrong_pin_stops_the_signing,
    a_tampered_share_is_refused,
    a_record_changed_after_ca_init_is_refused,
    a_file_is_written_attested_and_read_back,
    data_on_a_card_is_replaced_and_cleared_only_when_told,
    list_tells_what_each_object_holds,
    list_and_attest_may_inspect_a_root_holders_card,
    an_admin_and_a_stage_ca_have_objects_of_their_own,
    intermediates_certify_what_the_manifest_lists,
    the_transport_ca_certifies_the_nodes_and_nothing_else,
]


def agents():
    """Each `gpg-agent` and `scdaemon`, with the GnuPG home it serves."""
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            command = (proc / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
            if not any(name in command.split(" ")[0] for name in ("gpg-agent", "scdaemon")):
                continue
            environ = (proc / "environ").read_bytes().split(b"\0")
            parent = (proc / "stat").read_text().rsplit(")", 1)[1].split()[1]
        except OSError:
            continue
        home = next((v[10:].decode() for v in environ if v.startswith(b"GNUPGHOME=")), None)
        state = "no GNUPGHOME" if home is None else "exists" if Path(home).is_dir() else "deleted"
        print(f"     agent pid={proc.name} ppid={parent} home={home} ({state}): {command}")


def diagnose(lab):
    """What was running, and what the cards said, when a scenario failed."""
    log = lab.state / "card.log"
    found = subprocess.run(["pgrep", "-af", "virtual-card|scdaemon|lab/card|trust-ops"], capture_output=True, text=True)
    print("     processes:", found.stdout.strip() or "none")
    print("     card.log:", log.read_text()[-2000:] if log.exists() else "none", flush=True)
    agents()
    for command in (
        "ss -tanp | grep -E '3596[34]'",
        "journalctl -u pcscd --no-pager -o short-monotonic | grep -v Transmit | tail -25",
    ):
        done = subprocess.run(["bash", "-c", command], capture_output=True, text=True)
        print(done.stdout, flush=True)


def main(tool, *names):
    started = time.monotonic()
    prepared = base(tool)
    print(f"ok   base ceremony ({time.monotonic() - started:.0f}s)", flush=True)
    failed = 0
    for scenario in CHECKS + SCENARIOS:
        if names and scenario.__name__ not in names:
            continue
        began, lab = time.monotonic(), Lab(tool, prepared)
        try:
            scenario(lab)
            verdict = "ok  "
        except Exception as error:  # one scenario's failure does not stop the rest
            failed, verdict = failed + 1, f"FAIL {error!r}\n    "
            diagnose(lab)
        finally:
            lab.card("remove", check=False)
        print(f"{verdict} {scenario.__name__} ({time.monotonic() - began:.0f}s)", flush=True)
    print(f"{failed} failed, {time.monotonic() - started:.0f}s in all")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main(*sys.argv[1:])
