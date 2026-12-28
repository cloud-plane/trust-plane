# SPDX-License-Identifier: Apache-2.0
#
# The lab's ceremony machine (lab/ceremony): a 3-of-4 root and dev transport CA
# with the **shipped** `trust-ops-tier0`, on a host that passes its check, the
# four virtual cards inserted one at a time as the tool asks for them (design
# 4.1, 12.1, 12.7). Cards keep their keys across a restart of the machine.
{ pkgs, ... }:
pkgs.testers.runNixOSTest {
  name = "lab-ceremony";

  nodes.machine =
    { lib, ... }:
    {
      imports = [ ../lab/ceremony ];
      # no network card, as on the lab machine; the driver does not need one
      virtualisation.vlans = [ ];
      virtualisation.qemu.networkingOptions = lib.mkForce [ "-nic none" ];
      environment.systemPackages = [ pkgs.python3 ];
    };

  testScript = ''
    import json
    import shlex

    key = "5a" * 32
    work = "/home/officer/t0"
    ceremony = f"{work}/ceremony"

    def officer(command):
        return machine.succeed(f"su - officer -c {shlex.quote(command)}")

    machine.wait_for_unit("pcscd.service")

    with subtest("four custodians prepare their cards"):
        officer(f"lab-custodians {work}/custodians")
        officer(f"lab-manifest {work}/custodians {ceremony}")

    pin = machine.succeed(f"sha256sum {ceremony}/tier0.json").split()[0]

    def tier0(command, then=""):
        run = (
            f"MGMT_KEY={key} PIN=123456 CARD_CMD=card python3 -I ${./piv-vpcd/answer.py}"
            f" trust-ops-tier0 {command} --ceremony-dir {ceremony} --manifest-sha256 {pin} 2>&1"
        )
        return officer(run + then)

    with subtest("the cards survive a power cycle"):
        machine.execute("su - officer -c poweroff", check_return=False)
        machine.wait_for_shutdown()
        machine.start()
        machine.wait_for_unit("pcscd.service")

    with subtest("the host passes the check of the shipped tool"):
        out = officer("trust-ops-tier0 env check --env dev 2>&1")
        assert "no interface up" in out, out

    with subtest("ca init: three of four, cards inserted as asked"):
        for ca in ["root", "transport --env dev --site lab"]:
            out = tier0(f"ca init --ca {ca} --actor officer")
            assert "insert the YubiKey of any one of: t0-1" in out, out
            assert "insert your YubiKey, card 3237998084" in out, out
            assert "t0-4: remove card 3237998084" in out, out

    csr = f"{ceremony}/ca/dev-lab-transport/ca.csr.pem"
    ticket = {
        "id": "dev-transport-1", "ca": "root", "env": "dev", "profile": "sub-ca",
        "subject_cn": "trust-lab dev-lab-transport CA", "ttl_days": 90,
        "for_ca": "dev-lab-transport",
        "csr_sha256": machine.succeed(f"sha256sum {csr}").split()[0],
    }
    officer(f"echo {shlex.quote(json.dumps(ticket))} > {work}/ticket.json")

    with subtest("ca sign: any three of the four"):
        officer("card remove")
        approved = machine.succeed(f"sha256sum {work}/ticket.json").split()[0]
        sign = (f"ca sign --ca root --csr {csr} --ticket {work}/ticket.json"
                f" --ticket-sha256 {approved} --actor officer")

        def recorded_head():
            out = officer(f"trust-ops-tier0 verify --ceremony-dir {ceremony}"
                          f" --manifest-sha256 {pin}")
            return out.split("audit head ")[1].split()[0]

        def refused(command, says):
            out = tier0(command, " || echo REFUSED")
            assert "REFUSED" in out and says in out, out
            assert "PIN of card" not in out, out

        stale = recorded_head()
        refused(sign, "--audit-head is required")
        # the refused run moved the head
        refused(f"{sign} --audit-head {stale}", "not the recorded head")
        out = tier0(f"{sign} --audit-head {recorded_head()}")
        assert "You are about to authorise" in out, out
        assert out.count("OpenPGP PIN of card") == 3, out
        officer(f"openssl verify -CAfile {ceremony}/ca/root/ca.crt.pem"
                f" {ceremony}/ca/dev-lab-transport/ca.crt.pem")

    with subtest("verify needs no card"):
        officer("card remove")
        officer(f"trust-ops-tier0 verify --ceremony-dir {ceremony} --manifest-sha256 {pin}")
  '';
}
