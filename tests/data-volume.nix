# SPDX-License-Identifier: Apache-2.0
#
# The data volume (design 4.3), with OpenBao (a dynamic user) and etcd (a fixed
# one) keeping their state on it.
#  - before provisioning, the node boots and the services stay down
#  - `init` refuses a disk that is not blank
#  - after provisioning, a reboot unlocks the volume unattended
#  - what the services write is not readable from the raw disk
#  - with another boot state the TPM refuses; the recovery passphrase works
{ self, pkgs, ... }:
let
  pki = import ./lib/pki.nix {
    inherit pkgs;
    nodes = [ "machine" ];
  };
  passphrase = "test-recovery-passphrase-0123456789";
in
pkgs.testers.runNixOSTest {
  name = "trust-data-volume";

  nodes.machine = {
    imports = [ self.nixosModules.default ];

    virtualisation.tpm.enable = true;
    virtualisation.memorySize = 1536;
    virtualisation.emptyDiskImages = [
      512 # the data volume
      64 # a disk that already holds something
    ];

    trust.openbaoRoot = {
      enable = true;
      tls = {
        certFile = "${pki}/machine.chain.pem";
        keyFile = "${pki}/machine.key";
        caFile = "${pki}/root.pem";
      };
    };
    services.etcd.enable = true;

    trust.dataVolume = {
      enable = true;
      device = "/dev/vdb";
      directories = {
        "/var/lib/private/openbao".units = [ "openbao" ];
        "/var/lib/etcd".units = [ "etcd" ];
      };
    };

    environment.systemPackages = [
      pkgs.etcd
      pkgs.cryptsetup
      pkgs.tpm2-tools
    ];
  };

  testScript = ''
    import json

    INIT = "echo ${passphrase} | trust-data-volume init"
    ENV = "export BAO_ADDR=https://machine:8200 BAO_CACERT=${pki}/root.pem; "
    MOUNTS = ["/var/lib/private/openbao", "/var/lib/etcd"]

    def reboot():
        machine.succeed("sync")
        machine.shutdown()
        machine.start()
        machine.wait_for_unit("multi-user.target")

    def on_volume():
        for path in MOUNTS:
            source = machine.succeed(f"findmnt -no SOURCE {path}")
            assert "/dev/mapper/trustdata" in source, source

    start_all()

    with subtest("unprovisioned: the node boots and the services stay down"):
        machine.wait_for_unit("multi-user.target")
        machine.fail("systemctl is-active openbao")
        machine.fail("systemctl is-active etcd")
        machine.succeed("test -z \"$(find /var/lib/private/openbao /var/lib/etcd -type f)\"")

    with subtest("init refuses a disk that is not blank"):
        machine.succeed("mkfs.ext4 -q /dev/vdc")
        machine.succeed("mkdir -p /tmp/bad && cp -r /run/current-system/sw/bin/trust-data-volume /tmp/bad/")
        machine.succeed("sed 's|/dev/vdb|/dev/vdc|' /tmp/bad/trust-data-volume > /tmp/bad/other")
        out = machine.fail("echo ${passphrase} | bash /tmp/bad/other init 2>&1")
        assert "not blank" in out, out
        machine.succeed("blkid -p /dev/vdc | grep -q ext4")

    with subtest("init, then a reboot unlocks with the TPM and the services start"):
        machine.succeed(INIT)
        machine.fail(INIT)  # not blank any more
        reboot()
        machine.wait_for_unit("openbao.service")
        machine.wait_for_unit("etcd.service")
        on_volume()
        machine.wait_for_open_port(8200)
        init = json.loads(machine.succeed(ENV + "bao operator init -key-shares=1 -key-threshold=1 -format=json"))
        unseal = ENV + f"bao operator unseal {init['unseal_keys_b64'][0]}"
        machine.succeed(unseal)
        machine.wait_until_succeeds("etcdctl put probe plaintext-marker-7f3a")

    with subtest("the raw disk does not show what the services wrote"):
        machine.succeed("sync")
        machine.succeed("grep -rqa plaintext-marker-7f3a /var/lib/etcd")
        machine.fail("grep -qa plaintext-marker-7f3a /dev/vdb")

    with subtest("a reboot keeps the data"):
        reboot()
        machine.wait_for_unit("etcd.service")
        on_volume()
        machine.wait_until_succeeds("etcdctl get probe | grep -q plaintext-marker-7f3a")
        machine.wait_for_open_port(8200)
        machine.succeed(unseal)

    with subtest("another boot state: the TPM refuses, the recovery passphrase opens"):
        machine.succeed("systemctl stop openbao etcd var-lib-private-openbao.mount var-lib-etcd.mount")
        machine.succeed("systemctl stop 'var-lib-trust\\x2ddata.mount' systemd-cryptsetup@trustdata.service")
        attach = "systemd-cryptsetup attach probe /dev/vdb - tpm2-device=auto,headless=true"
        attach = "${pkgs.systemd}/lib/systemd/" + attach
        machine.succeed(attach)
        machine.succeed("cryptsetup close probe")
        machine.succeed("tpm2_pcrextend 7:sha256=" + "11" * 32)
        machine.fail("timeout 60 " + attach)
        machine.succeed("echo -n ${passphrase} | cryptsetup open --key-file=- /dev/vdb probe")
  '';
}
