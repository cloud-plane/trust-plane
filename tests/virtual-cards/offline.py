# SPDX-License-Identifier: Apache-2.0
"""What needs no card once the ceremony is saved: refusals the tool makes
before it asks for one, and what a ceremony leaves behind (design 4.1, 12.10).

Each check gets its own copy of the saved ceremony. `offline` runs the tool
with an empty reader, so a refusal that came to need a card would time out.
"""

import base64
import contextlib
import json
import shutil
import subprocess
import tempfile

from lab import CUSTODIANS, OBJECT, SERIAL, expect, openssl, request, sha256

ROOT_SUBJECT = "CN=trust-lab Root CA (DEV),OU=Platform Security,O=Example Corp,C=DE"
TRANSPORT_SUBJECT = "CN=trust-lab dev-transport CA,OU=Platform Security,O=Example Corp,C=DE"


def x509(path, *args):
    return openssl("x509", "-in", path, "-noout", *args).stdout.strip()


def subject(path, field="subject"):
    return x509(path, f"-{field}", "-nameopt", "RFC2253").split("=", 1)[1]


def refused(lab, args, says, **options):
    return expect(lab.offline(*args, **options), False, says)


def nothing_issued(lab, ticket_id):
    assert not (lab.ceremony / "issued" / ticket_id).exists(), f"{ticket_id} was issued"


def root_signs(lab, name="again", run_env=None, csr=None, **fields):
    """The arguments of another signing of the transport CA's request by the root."""
    csr = csr or lab.transport_csr
    # the transport CA has its certificate already, which is refused first
    (lab.ceremony / "ca/dev-transport/ca.crt.pem").unlink(missing_ok=True)
    return lab.sign_args("root", csr, lab.ticket(name, csr, **fields), env=run_env)


def transport_signs(lab, name="node-2", csr=None, env="dev", **fields):
    csr = csr or request(lab.home, name, "bao-1")
    return lab.sign_args("transport", csr, lab.node_ticket(name, csr, **fields), env=env)


def forge_record(lab, label, **changes):
    """Change the record in the tree, as someone who can write it would."""
    path = lab.ceremony / "ca" / label / "ca-record.json"
    record = json.loads(path.read_text())
    for field, value in changes.items():
        record[field] = value
    path.write_text(json.dumps(record))


# what the ceremony left behind


def the_ceremony_files_are_what_they_should_be(lab):
    root = lab.ceremony / "ca/root/ca.crt.pem"
    openssl("verify", "-CAfile", root, root)
    assert subject(root) == ROOT_SUBJECT, subject(root)
    assert subject(root, "issuer") == ROOT_SUBJECT
    text = x509(root, "-text")
    for part in ("ecdsa-with-SHA384", "CA:TRUE, pathlen:2", "Certificate Sign, CRL Sign", "Public-Key: (384 bit)"):
        assert part in text, part
    csr = lab.transport_csr
    openssl("req", "-in", csr, "-verify", "-noout")
    assert TRANSPORT_SUBJECT in openssl("req", "-in", csr, "-noout", "-subject", "-nameopt", "RFC2253").stdout
    record = json.loads((lab.ceremony / "ca/root/ca-record.json").read_text())
    assert (record["ca"], record["curve"], record["threshold"]) == ("root", "P-384", 2), record
    point = subprocess.run(
        ["openssl", "pkey", "-pubin", "-outform", "DER"],
        input=x509(root, "-pubkey").encode(), capture_output=True, check=True,
    ).stdout[-97:]  # fmt: skip
    point_file = lab.home / "point"
    point_file.write_bytes(point)
    assert record["public_key_sha256"] == sha256(point_file), "the record names the certificate's key"
    assert [h["piv_object"] for h in record["holders"]] == [OBJECT["root"]] * len(CUSTODIANS)
    assert "PGP MESSAGE" not in json.dumps(record)


@contextlib.contextmanager
def throwaway_gpg():
    """`gpg` in a home of its own, with nothing left running. Even listing a
    message starts an `scdaemon`, and one left behind keeps the card from the
    next home that wants it."""
    with tempfile.TemporaryDirectory(prefix="vcard-gpg") as home:
        try:
            yield ["gpg", "--homedir", home, "--batch"]
        finally:
            subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], check=True)


def the_wrapped_shares_are_for_their_holders_only(lab):
    for name in CUSTODIANS:
        share = lab.home / "shares/root" / f"{name}.share.pgp"
        person = json.loads((lab.state / "public" / f"{name}.json").read_text())
        with throwaway_gpg() as gpg:
            keys = subprocess.run(
                [*gpg, "--with-colons", "--show-keys"], input=person["public_key_armor"],
                capture_output=True, text=True, check=True,
            ).stdout  # fmt: skip
            packets = subprocess.run([*gpg, "--list-packets", share], capture_output=True, text=True)
        rows = [line.split(":") for line in keys.splitlines()]
        subkey = next(row[4] for row in rows if row[0] == "sub" and "e" in row[11])
        listing = packets.stdout + packets.stderr
        assert listing.count("pubkey enc packet") == 1 and subkey in listing, listing
    assert not list(lab.ceremony.rglob("*.share.pgp")), "no share in the directory that is committed"


def the_chain_verifies_and_each_certificate_has_its_profile(lab):
    root = lab.ceremony / "ca/root/ca.crt.pem"
    transport = lab.issued("base")
    node = lab.issued("node-bao-1")
    openssl("verify", "-CAfile", root, "-untrusted", transport, node)
    openssl("verify", "-CAfile", root, "-untrusted", lab.issued("node-bao-1", "chain.pem"), node)
    assert subject(transport) == TRANSPORT_SUBJECT and subject(transport, "issuer") == ROOT_SUBJECT
    assert subject(node) == "CN=bao-1" and subject(node, "issuer") == TRANSPORT_SUBJECT
    text = x509(transport, "-text")
    for part in ("CA:TRUE, pathlen:0", "Certificate Sign, CRL Sign", "Name Constraints: critical", "IP:10.0.0.0/255.255.255.0"):
        assert part in text, part
    text = x509(node, "-text")
    for part in ("CA:FALSE", "TLS Web Server Authentication, TLS Web Client Authentication",
                 "DNS:bao-1.example.test, IP Address:10.0.0.1", "Digital Signature"):  # fmt: skip
        assert part in text, part
    requested = openssl("req", "-in", lab.home / "node-bao-1.csr", "-noout", "-pubkey").stdout.strip()
    assert x509(node, "-pubkey") == requested, "the requester's key, not another"
    days = 90 * 86400
    assert "will not expire" in x509(node, "-checkend", days - 3600)
    assert openssl("x509", "-in", node, "-noout", "-checkend", days + 60, check=False).returncode == 1
    assert node.stat().st_mode & 0o777 == 0o644


def each_issuance_is_kept_with_its_evidence(lab):
    for name in ("cert.crt.pem", "ticket.json", "request.csr.pem", "chain.pem"):
        assert lab.issued("base", name).is_file(), name
    assert lab.issued("base").read_bytes() == (lab.ceremony / "ca/dev-transport/ca.crt.pem").read_bytes()
    assert lab.issued("base", "chain.pem").read_text().count("BEGIN CERTIFICATE") == 2
    assert lab.issued("node-bao-1", "chain.pem").read_text().count("BEGIN CERTIFICATE") == 3


def the_audit_log_records_every_run_without_a_share_or_a_host_path(lab):
    log = lab.logs()
    for part in ('"dev_build":true', '"action":"ca_init"', '"action":"ca_sign"', "artifact_sha256",
                 "public_key_sha256", "certificate_sha256", '"profile":"sub-ca"', '"role":"ticket"',
                 '"role":"certificate"', '"card_pin_retries":3', '"card_touch":"on"', '"card_touch":"fixed"',
                 '"target":"issued/node-bao-1/cert.crt.pem"', '"target":"ca/dev-transport/ca.crt.pem"'):  # fmt: skip
        assert part in log, part
    for needle in ("PGP", "TPS1", "BEGIN", str(lab.home)):
        assert needle not in log, f"{needle} is in the log"
    root_init = lab.logs("tier0-ca-init").count('"action":"card_write"')
    assert root_init == 2 * len(CUSTODIANS), f"one write per holder and CA: {root_init}"
    for run in (lab.ceremony / "audit").glob("*sign*.jsonl"):
        assert run.read_text().count('"action":"card_read"') == 2, "the quorum, no more"


def each_runs_audit_file_names_the_run_before_it(lab):
    runs = []
    for path in (lab.ceremony / "audit").glob("*.jsonl"):
        lines = [json.loads(line) for line in path.read_text().splitlines()]
        runs.append((json.dumps(lines[0]["detail"], separators=(",", ":")), lines[-1]["line_hash"]))
    firsts = [d for d, _ in runs if '"prev_run":"none"' in d]
    assert len(firsts) == 1, "one run starts the chain"
    named = sum(1 for _, head in runs if any(f'"prev_run_head":"{head}"' in d for d, _ in runs))
    assert named == len(runs) - 1, f"{named} of {len(runs)} runs are named by the next"


def verify_accepts_the_saved_tree_and_refuses_another_pin(lab):
    shutil.rmtree(lab.cards)
    expect(lab.verify(), True, "2 CA records, 2 CA certificates, 2 issued, 4 audit runs")
    expect(lab.verify(pin="0" * 64), False, "tier0.json")


def verify_holds_the_tree_to_its_audit(lab):
    head = next(l for l in expect(lab.verify(), True).output.splitlines() if l.startswith("audit head ")).split()[-1]
    expect(lab.verify("--audit-head", head), True)
    saved = lab.home / "audited-tree"
    shutil.copytree(lab.ceremony, saved)

    def restore():
        shutil.rmtree(lab.ceremony)
        shutil.copytree(saved, lab.ceremony)

    node = lab.ceremony / "issued/node-bao-1"
    forged = lab.ceremony / "issued/node-bao-2"
    shutil.copytree(node, forged)
    ticket = json.loads((forged / "ticket.json").read_text()) | {"id": "node-bao-2"}
    (forged / "ticket.json").write_text(json.dumps(ticket))
    expect(lab.verify(), False, "issued/node-bao-2/: no successful ca sign")
    restore()
    shutil.rmtree(node)
    expect(lab.verify(), False, "issued/node-bao-1/ is missing")
    restore()
    shutil.rmtree(lab.ceremony / "ca/dev-transport")
    expect(lab.verify(), False, "ca/dev-transport/ is missing")
    restore()
    # the newest run and what it made, both gone: only the head shows it
    runs = sorted((lab.ceremony / "audit").glob("*.jsonl"), key=lambda r: json.loads(r.read_text().split("\n")[0])["ts"])
    runs[-1].unlink()
    shutil.rmtree(node)
    expect(lab.verify(), True)
    expect(lab.verify("--audit-head", head), False, "is not the recorded head")
    restore()


def verify_finds_what_was_changed_or_removed(lab):
    node = "issued/node-bao-1"

    def alter(path, old, new):
        def change(tree):
            text = (tree / path).read_text()
            assert old in text, f"{old} not in {path}"
            (tree / path).write_text(text.replace(old, new, 1))

        return change

    def damage(tree):
        path = tree / node / "cert.crt.pem"
        der = bytearray(base64.b64decode("".join(l for l in path.read_text().splitlines() if "-----" not in l)))
        der[-3] ^= 1
        body = base64.encodebytes(bytes(der)).decode()
        path.write_text(f"-----BEGIN CERTIFICATE-----\n{body}-----END CERTIFICATE-----\n")

    def reissue(field, value):
        def change(tree):
            path = tree / node / "ticket.json"
            path.write_text(json.dumps(json.loads(path.read_text()) | {field: value}))

        return change

    def drop_a_run(tree):
        runs = sorted((tree / "audit").glob("*.jsonl"), key=lambda r: json.loads(r.read_text().split("\n")[0])["ts"])
        runs[1].unlink()

    def edit_a_line(tree):
        run = next((tree / "audit").glob("*.jsonl"))
        alter(run.relative_to(tree), '"actor":"officer"', '"actor":"eve"')(tree)

    def cut_chain(tree):
        path = tree / node / "chain.pem"
        end = "-----END CERTIFICATE-----\n"
        path.write_text(end.join(path.read_text().split(end)[:2]) + end)

    def newline(tree):
        with open(tree / node / "request.csr.pem", "a") as csr:
            csr.write("\n")

    cases = [
        (damage, node),
        (newline, "not the one the ticket names"),
        (alter("ca/root/ca-record.json", '"threshold": 2', '"threshold": 1'), "threshold"),
        (drop_a_run, "not the run before it"),
        (edit_a_line, "audit/"),
        *[
            (alter(f"{node}/ticket.json", '"ca": "dev-transport"', f'"ca": "{s}"'), "not a CA of this tree that verified")
            for s in ("../ca/dev-transport", "dev-nowhere")
        ],
        *[(reissue(f, v), node) for f, v in (("ttl_days", 30), ("san", ["evil.example.test"]), ("profile", "operator"))],
        (cut_chain, "not exactly the certificate, its signer and the root"),
        (lambda tree: (tree / "ca/root/ca.crt.pem").unlink(), "ca/root/ca.crt.pem is missing"),
    ]
    saved = lab.home / "saved-tree"
    shutil.copytree(lab.ceremony, saved)
    for change, says in cases:
        shutil.rmtree(lab.ceremony)
        shutil.copytree(saved, lab.ceremony)
        change(lab.ceremony)
        expect(lab.verify(), False, says)


# refusals of `ca sign`


def a_record_that_disagrees_with_the_roster_is_refused(lab):
    # the manifest moves on and the record no longer says what it asks for
    for change, says in (
        (lambda m: m["root"].update(threshold=3), "threshold"),
        (lambda m: m["root"]["holders"].reverse(), "differs from the roster"),
    ):
        saved = (lab.ceremony / "tier0.json").read_text()
        lab.edit_manifest(change)
        refused(lab, root_signs(lab), says)
        (lab.ceremony / "tier0.json").write_text(saved)
    nothing_issued(lab, "again")


def a_record_the_tree_was_given_is_refused(lab):
    args = root_signs(lab)
    path = lab.ceremony / "ca/root/ca-record.json"
    record = path.read_text()
    holders = json.loads(record)["holders"]
    swapped = [holders[0] | {"name": "t0-2"}, *holders[1:]]
    for changes in ({"threshold": 1}, {"ca": "dev-transport"}, {"holders": swapped}):
        forge_record(lab, "root", **changes)
        refused(lab, args, "not the record ca init wrote")
        path.write_text(record)
    forge_record(lab, "root", public_key_sha256="0" * 64)
    refused(lab, args, "made this key")
    nothing_issued(lab, "again")


def a_ticket_that_does_not_match_the_request_or_the_signer_is_refused(lab):
    node = {"profile": "node", "for_ca": "dev-transport"}
    for fields, says in (
        ({"csr_sha256": "0" * 64}, "csr_sha256"),
        ({"subject_cn": "someone else"}, "the subject of a CA for dev-transport"),
        ({"for_ca": None}, "names the CA it is for"),
        ({"for_ca": "dev-nowhere"}, "not a transport or admin CA"),
        (node, "signs sub-ca and bao-intermediate certificates"),
        ({"profile": "node"}, "signs sub-ca"),
        ({"profile": "god"}, "unknown profile"),
        ({"ttl_days": 366}, "ttl_days"),
        ({"ttl_days": 0}, "ttl_days"),
        ({"san": ["a.example.test"]}, "no subject alternative names"),
        ({"ca": "dev-transport"}, "not root"),
        ({"env": "stage"}, "not root in dev"),
        ({"id": "../escape"}, "file name"),
        ({"extra": True}, "does not parse"),
    ):
        refused(lab, root_signs(lab, run_env="dev", **fields), says)
    nothing_issued(lab, "again")
    assert not (lab.ceremony / "escape").exists()


def a_request_without_proof_of_possession_or_the_tickets_names_is_refused(lab):
    refused(lab, transport_signs(lab, subject_cn="bao-9"), "not the ticket's")
    good = request(lab.home, "broken", "bao-1")
    der = bytearray(subprocess.run(["openssl", "req", "-in", good, "-outform", "DER"], capture_output=True, check=True).stdout)
    der[-1] ^= 1
    broken = lab.home / "broken.pem"
    body = base64.encodebytes(bytes(der)).decode()
    broken.write_text(f"-----BEGIN CERTIFICATE REQUEST-----\n{body}-----END CERTIFICATE REQUEST-----\n")
    refused(lab, transport_signs(lab, csr=broken), "signature")
    refused(lab, transport_signs(lab, san=[]), "subject alternative names")
    refused(lab, transport_signs(lab, san=["*.example.test"]), "")
    nothing_issued(lab, "node-2")


def the_certificate_must_be_the_signing_cas_own(lab):
    args = root_signs(lab)
    root = lab.ceremony / "ca/root/ca.crt.pem"
    openssl(
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-sha384", "-days", "1",
        "-subj", "/C=DE/O=Example Corp/OU=Platform Security/CN=trust-lab Root CA (DEV)",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:2", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", "other.key", "-out", "other.crt", cwd=lab.home,
    )  # fmt: skip
    for other in (lab.issued("base"), lab.home / "other.crt"):
        root.write_bytes(other.read_bytes())
        refused(lab, args, "no successful ca init in audit/ made it")
    nothing_issued(lab, "again")


def a_ticket_signs_once(lab):
    before = lab.issued("base").read_bytes()
    refused(lab, root_signs(lab, name="base"), "already signed")
    assert lab.issued("base").read_bytes() == before


def a_ca_keeps_the_certificate_it_has(lab):
    ticket = lab.ticket("second", lab.transport_csr)
    refused(lab, lab.sign_args("root", lab.transport_csr, ticket), "already exists")
    nothing_issued(lab, "second")


def a_transport_record_is_valid_in_its_own_env_only(lab):
    stage = lab.ceremony / "ca/stage-transport"
    shutil.copytree(lab.ceremony / "ca/dev-transport", stage)
    csr = request(lab.home, "s", "bao-1")
    args = lab.sign_args("transport", csr, lab.node_ticket("s", csr, env="stage"), env="stage")
    refused(lab, args, "ca/stage-transport/: no successful ca init")
    forge_record(lab, "dev-transport", env="stage")
    refused(lab, transport_signs(lab), "not the record ca init wrote")
    nothing_issued(lab, "node-2")
    nothing_issued(lab, "s")


def a_roster_overlap_stops_every_ceremony(lab):
    export = lab.ceremony / "tier1/lab.json"
    fingerprint = json.loads((lab.state / "public/t0-1.json").read_text())["fingerprint"]
    text = json.loads(export.read_text())
    text["operators"][0]["fingerprint"] = fingerprint
    export.write_text(json.dumps(text))
    refused(lab, root_signs(lab), "E_OVERLAP")
    refused(lab, ["ca", "init", "--ca", "root"], "E_OVERLAP", ceremony=lab.ceremony)
    nothing_issued(lab, "again")


def prod_and_an_unpinned_manifest_are_refused(lab):
    expect(lab.offline(*root_signs(lab), pin="0" * 64), False)
    fresh = lab.fresh()
    expect(lab.offline("ca", "init", "--ca", "root", ceremony=fresh, pin="0" * 64), False)
    assert not list((fresh / "audit").iterdir()), "nothing audited for an unpinned document"
    refused(lab, root_signs(lab, run_env="prod"), "a dev build refuses prod")
    refused(lab, ["ca", "init", "--ca", "root", "--env", "prod"], "a dev build refuses prod", ceremony=fresh)
    assert not (fresh / "ca").exists()
    nothing_issued(lab, "again")


def an_unwritable_output_is_refused_before_any_card_is_read(lab):
    shutil.rmtree(lab.ceremony / "issued")
    (lab.ceremony / "issued").write_text("a file, which stops root too")
    reads = lab.logs().count('"action":"card_read"')
    expect(lab.offline(*transport_signs(lab, name="locked")), False)
    assert lab.logs().count('"action":"card_read"') == reads


def a_ticket_for_an_env_the_manifest_lacks_is_refused(lab):
    ticket = lab.ticket("nowhere", lab.transport_csr, env="nowhere")
    (lab.ceremony / "ca/dev-transport/ca.crt.pem").unlink()
    refused(lab, lab.sign_args("root", lab.transport_csr, ticket), "which the manifest does not define")


def a_sub_ca_signs_nothing_without_the_root_certificate(lab):
    (lab.ceremony / "ca/root/ca.crt.pem").unlink()
    refused(lab, transport_signs(lab), "ca/root/ca.crt.pem")
    nothing_issued(lab, "node-2")


def new_ca_names_refuse_a_certificate_made_without_them(lab):
    lab.edit_manifest(lambda m: m.update(ca_names={"organization": "Another"}))
    refused(lab, root_signs(lab), "(?s)is not the ticket's.*ca_names|ca_names.*is not the ticket's")
    nothing_issued(lab, "again")


def a_ticket_outside_what_the_manifest_allows_signs_nothing(lab):
    mount, cn = "pki-infra", "trust-lab dev-pki-infra CA"
    csr = request(lab.home, mount, cn)
    base = {"profile": "bao-intermediate", "mount": mount, "subject_cn": cn}
    for fields, says in (
        ({"mount": None}, "names the mount"),
        ({"mount": "pki-x"}, "pki-x"),
        ({"san": ["a.example.test"]}, "no subject alternative names"),
        ({"subject_cn": "trust-lab dev-transport CA"}, "trust-lab dev-pki-infra CA"),
        ({"for_ca": "dev-transport"}, "for_ca"),
        ({"profile": "sub-ca", "for_ca": "dev-transport", "subject_cn": "trust-lab dev-transport CA"}, "mount"),
    ):
        ticket = lab.ticket("int", csr, **base | fields)
        (lab.ceremony / "ca/dev-transport/ca.crt.pem").unlink(missing_ok=True)
        refused(lab, lab.sign_args("root", csr, ticket, env="dev"), says)
    lab.edit_manifest(lambda m: m["envs"]["dev"].pop("intermediates"))
    refused(lab, lab.sign_args("root", csr, lab.ticket("int", csr, **base), env="dev"), "intermediates")
    nothing_issued(lab, "int")


def a_manifest_without_transport_names_gets_no_transport_ca(lab):
    lab.edit_manifest(lambda m: m["envs"]["dev"].pop("transport_names"))
    refused(lab, root_signs(lab), "transport_names")
    nothing_issued(lab, "again")


# refusals of `ca init` and `card`


def ca_init_refuses_what_the_manifest_does_not_allow(lab):
    fresh = lab.fresh()
    refused(lab, ["ca", "init", "--ca", "admin", "--env", "stage"], "defines no stage-admin CA", ceremony=fresh)
    refused(lab, ["ca", "init", "--ca", "transport"], "--env is required", ceremony=fresh)
    refused(lab, ["ca", "init", "--ca", "root"], "--actor <ACTOR>", ceremony=fresh, actor=None)
    layered = lab.fresh(lambda m: m["envs"]["dev"]["transport"].update(passphrase_layer=True))
    refused(lab, ["ca", "init", "--ca", "transport", "--env", "dev"], "passphrase_layer", ceremony=layered)
    for directory in (fresh, layered):
        assert not (directory / "ca").exists()


def the_roots_object_is_gated_as_prod_in_a_dev_build(lab):
    serial, out = SERIAL["t0-1"], lab.home / "out"
    junk = lab.home / "junk"
    junk.write_bytes(b"x")
    for args in (
        ["read", "--out", out],
        ["write", "--file", junk],
        ["clear", "--replace"],
    ):
        refused(lab, ["card", *args, "--env", "dev", "--serial", serial, "--object", OBJECT["root"]], "root CA", hook=False)
    assert not out.exists()


def card_commands_refuse_bad_input_before_any_card(lab):
    junk = lab.home / "junk"
    junk.write_bytes(b"x")
    target = ["--env", "dev", "--serial", SERIAL["t0-1"], "--object"]
    for bad in ("../x", "", "7e0001", "5f00"):
        expect(lab.offline("card", "write", *target, bad, "--file", junk), False)
    expect(lab.offline("card", "write", *target, "5fc115", "--file", "/nonexistent/file"), False)
    refused(lab, ["card", "list", "--env", "dev", "--serial", "999"], "not a custodian")
    refused(lab, ["card", "write", "--env", "dev", "--serial", "999", "--object", "5fc115", "--file", junk],
            "not a custodian")  # fmt: skip
    assert '"outcome":"failed"' in lab.logs("not a custodian")


CHECKS = [
    the_ceremony_files_are_what_they_should_be,
    the_wrapped_shares_are_for_their_holders_only,
    the_chain_verifies_and_each_certificate_has_its_profile,
    each_issuance_is_kept_with_its_evidence,
    the_audit_log_records_every_run_without_a_share_or_a_host_path,
    each_runs_audit_file_names_the_run_before_it,
    verify_accepts_the_saved_tree_and_refuses_another_pin,
    verify_holds_the_tree_to_its_audit,
    verify_finds_what_was_changed_or_removed,
    a_record_that_disagrees_with_the_roster_is_refused,
    a_record_the_tree_was_given_is_refused,
    a_ticket_that_does_not_match_the_request_or_the_signer_is_refused,
    a_request_without_proof_of_possession_or_the_tickets_names_is_refused,
    the_certificate_must_be_the_signing_cas_own,
    a_ticket_signs_once,
    a_ca_keeps_the_certificate_it_has,
    a_transport_record_is_valid_in_its_own_env_only,
    a_roster_overlap_stops_every_ceremony,
    prod_and_an_unpinned_manifest_are_refused,
    an_unwritable_output_is_refused_before_any_card_is_read,
    a_ticket_for_an_env_the_manifest_lacks_is_refused,
    a_sub_ca_signs_nothing_without_the_root_certificate,
    new_ca_names_refuse_a_certificate_made_without_them,
    a_ticket_outside_what_the_manifest_allows_signs_nothing,
    a_manifest_without_transport_names_gets_no_transport_ca,
    ca_init_refuses_what_the_manifest_does_not_allow,
    the_roots_object_is_gated_as_prod_in_a_dev_build,
    card_commands_refuse_bad_input_before_any_card,
]
