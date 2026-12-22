# SPDX-License-Identifier: Apache-2.0
#
# `trust-tls` (design 4.3, 4.4): the node makes its own listener and client
# keys, only requests and certificates cross the boundary, and a certificate
# that does not fit the node is not installed.
{ self, pkgs, ... }:
let
  pki = import ./lib/pki.nix {
    inherit pkgs;
    nodes = [
      "machine"
      "other"
    ];
  };
in
pkgs.testers.runNixOSTest {
  name = "trust-node-tls";

  nodes.machine = {
    imports = [ self.nixosModules.default ];
    trust.nodeTls.enable = true;
    environment.systemPackages = [ pkgs.openssl ];
    users.users.nobody-else.isNormalUser = true;
  };

  testScript = ''
    tls = "/var/lib/trust/tls"

    def sign(kind, name, ca="transport", out=None):
        out = out or f"/root/{kind}.chain.pem"
        issuer = "${pki}/transport" if ca == "transport" else "/root/rogue"
        key = "${pki}/transport.key" if ca == "transport" else "/root/rogue.key"
        machine.succeed(
            f"printf 'basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,clientAuth\n"
            f"subjectAltName=DNS:{name}\n' > /root/leaf.ext",
            f"openssl x509 -req -in /root/{kind}.csr -CA {issuer}.pem -CAkey {key}"
            " -set_serial 7 -sha384 -days 30 -extfile /root/leaf.ext -out /root/leaf.pem",
            f"cat /root/leaf.pem {issuer}.pem > {out}",
        )
        return out

    machine.wait_for_unit("multi-user.target")

    with subtest("keys are made on the node and stay private"):
        for kind, key in (("server", "server.key"), ("client", "node-client.key")):
            machine.succeed(f"trust-tls csr {kind} > /root/{kind}.csr")
            machine.succeed(f"openssl req -in /root/{kind}.csr -noout -verify -subject | grep -q 'CN *= *machine'")
            assert machine.succeed(f"stat -c '%a %U' {tls}/{key}").strip() == "600 root"
        first = machine.succeed(f"sha256sum {tls}/server.key")
        machine.succeed("trust-tls csr server > /root/server.csr")
        assert machine.succeed(f"sha256sum {tls}/server.key") == first, "a second request made a new key"
        machine.fail("trust-tls status")

    with subtest("no certificate is accepted before the trust anchor"):
        sign("server", "machine")
        machine.fail("trust-tls install server < /root/server.chain.pem")
        machine.succeed("trust-tls install root < ${pki}/root.pem")

    with subtest("certificates that do not fit the node are refused"):
        machine.succeed(
            "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -days 30"
            " -subj /CN=rogue -keyout /root/rogue.key -out /root/rogue.pem"
        )
        # another CA, another name, the other key's certificate
        machine.fail(f"trust-tls install server < {sign('server', 'machine', ca='rogue', out='/root/bad.pem')}")
        machine.fail(f"trust-tls install server < {sign('server', 'other', out='/root/bad.pem')}")
        machine.fail(f"trust-tls install server < {sign('client', 'machine', out='/root/bad.pem')}")
        machine.fail(f"test -e {tls}/server.chain.pem")

    with subtest("a second trust anchor needs to be asked for"):
        machine.fail("trust-tls install root < /root/rogue.pem")
        machine.succeed(f"cmp {tls}/root.pem ${pki}/root.pem")
        machine.fail("trust-tls install root < ${pki}/transport.pem")

    with subtest("fitting certificates are installed"):
        machine.succeed("trust-tls install server < /root/server.chain.pem")
        machine.fail("trust-tls status")
        sign("client", "machine")
        machine.succeed("trust-tls install client < /root/client.chain.pem")
        machine.succeed("trust-tls status")

    with subtest("others read the anchor and the certificates, not the keys"):
        machine.succeed(f"su nobody-else -c 'cat {tls}/root.pem {tls}/server.chain.pem'")
        machine.fail(f"su nobody-else -c 'cat {tls}/server.key'")
        machine.fail(f"su nobody-else -c 'cat {tls}/node-client.key'")
  '';
}
