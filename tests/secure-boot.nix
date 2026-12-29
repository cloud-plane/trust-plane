# SPDX-License-Identifier: Apache-2.0
#
# TPM auto-unseal on a real Secure Boot chain (design 4.3): the node boots a
# signed lanzaboote image through UEFI firmware, with the unseal key bound to
# PCR 7 as on the hosts.
#  - Secure Boot is on, and nothing has extended the lock PCR (assumption A14,
#    for this firmware only)
#  - the node unseals by itself after a reboot
#  - with Secure Boot off (same disk, same TPM) the TPM refuses the key
#  - with Secure Boot restored the node unseals again
#  - a modified kernel is not booted
#
# The image layout and the throw-away signing keys come from lanzaboote's own
# test modules. They are not a public interface of lanzaboote: a lock update
# may break this test.
{ self, pkgs, ... }:
let
  pki = import ./lib/pki.nix {
    inherit pkgs;
    nodes = [ "machine" ];
  };
  lanzabooteTests = "${self.inputs.lanzaboote}/nix/tests/lanzaboote";
in
pkgs.testers.runNixOSTest {
  name = "trust-secure-boot";
  globalTimeout = 1800;

  nodes.machine =
    { lib, ... }:
    {
      imports = [
        self.nixosModules.default
        ./lib/restartable-tpm.nix
        self.inputs.lanzaboote.nixosModules.lanzaboote
        ../modules/measured-boot.nix
        "${lanzabooteTests}/common/lanzaboote.nix"
      ];

      # The signing keys of the test image, in place of the host's `sbctl` ones.
      boot.lanzaboote.pkiBundle = lib.mkForce "/var/lib/lanzaboote-test-fixture";
      # The sealed key and the OpenBao data must survive a reboot.
      lanzabooteTest.persistentRoot = true;

      virtualisation.memorySize = 2048;
      virtualisation.tpm.enable = true;

      trust.tpmUnseal = {
        enable = true;
        unsealTimeoutSeconds = 900;
      };

      trust.openbaoRoot = {
        enable = true;
        tls = {
          certFile = "${pki}/machine.chain.pem";
          keyFile = "${pki}/machine.key";
          caFile = "${pki}/root.pem";
        };
      };

      environment.systemPackages = [
        pkgs.jq
        pkgs.tpm2-tools
      ];
    };

  testScript =
    { nodes, ... }:
    (import "${lanzabooteTests}/common/image-helper.nix" { inherit (nodes) machine; })
    + ''
      import json
      import shutil

      ENV = "export BAO_ADDR=https://machine:8200 BAO_CACERT=${pki}/root.pem; "
      TPM = "export TPM2TOOLS_TCTI=device:/dev/tpmrm0; "

      def status():
          # `bao status` exits 2 while sealed; parse the JSON either way.
          return json.loads(machine.succeed(ENV + "bao status -format=json || true"))

      def pcr(n):
          out = machine.succeed(TPM + f"tpm2_pcrread sha256:{n}")
          return out.split("0x")[-1].strip()

      def wait_unsealed():
          machine.wait_until_succeeds(
              ENV + "bao status -format=json | jq -e '.sealed == false'", timeout=600
          )

      def secure_boot(state):
          out = machine.succeed("bootctl status")
          assert f"Secure Boot: {state}" in out, out

      def boot():
          machine.start(allow_reboot=True)
          machine.connected = False
          machine.wait_for_unit("openbao.service")
          machine.wait_for_open_port(8200)

      machine.wait_for_unit("openbao.service")
      machine.wait_for_open_port(8200)

      with subtest("Secure Boot is on, the lock PCR is untouched"):
          secure_boot("enabled (user)")
          assert pcr(14) == "0" * 64, "something extended the lock PCR at boot"

      with subtest("init, then seal the unseal key to this TPM"):
          init = json.loads(machine.succeed(
              ENV + "bao operator init -key-shares=1 -key-threshold=1 -format=json"
          ))
          key = init["unseal_keys_b64"][0]
          machine.succeed("trust-tpm-enroll /root/enroll")
          name = machine.succeed("cat /root/enroll/ak.name.hex").strip()
          machine.succeed(
              f"printf %s '{key}' | trust-tpm-makecredential"
              f" --ek /root/enroll/ek.pub --name {name} --out /root/cred.blob"
          )
          machine.succeed("trust-tpm-receive --cred /root/cred.blob && rm /root/cred.blob")
          wait_unsealed()
          sealed_pcr7 = pcr(7)

      with subtest("reboot: the node unseals without a human"):
          machine.succeed("sync")
          machine.shutdown()
          boot()
          wait_unsealed()
          secure_boot("enabled (user)")
          assert pcr(7) == sealed_pcr7
          machine.fail("trust-tpm-unseal")  # the lock PCR

      efi_vars = machine.state_dir / "machine-efi-vars.fd"
      saved_vars = machine.state_dir / "efi-vars.enrolled"

      with subtest("Secure Boot off: the TPM refuses the key"):
          # systemd-boot would enrol the keys again from the boot partition.
          machine.succeed("mv /boot/loader/keys /root/enrol-keys && sync")
          machine.shutdown()
          shutil.copy(efi_vars, saved_vars)
          efi_vars.unlink()  # the firmware's empty variable store
          boot()
          secure_boot("disabled")
          assert pcr(7) != sealed_pcr7
          assert pcr(14) == "0" * 64, "refusal must come from PCR 7, not the lock"
          machine.fail("trust-tpm-unseal")
          machine.wait_until_succeeds(
              "test $(systemctl show -P ExecMainStatus openbao-unseal.service) = 3",
              timeout=300,
          )
          assert status()["sealed"] is True

      with subtest("Secure Boot restored: the node unseals again"):
          machine.succeed("sync")
          machine.shutdown()
          shutil.copy(saved_vars, efi_vars)
          boot()
          secure_boot("enabled (user)")
          wait_unsealed()

      with subtest("a modified kernel is not booted"):
          machine.succeed("echo tampered | tee -a /boot/EFI/nixos/kernel-*.efi >/dev/null && sync")
          machine.crash()
          machine.start()
          machine.wait_for_console_text("hash does not match")
    '';
}
