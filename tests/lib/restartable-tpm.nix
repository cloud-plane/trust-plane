# SPDX-License-Identifier: Apache-2.0
#
# `swtpm` for a VM test node that restarts. The start script of `qemu-vm` leaves
# a helper that runs `swtpm_ioctl --stop` once QEMU is gone. A test that starts
# the machine again at once can have the new `swtpm` listening on that socket by
# then: the helper stops it, and the start fails with "TPM failure".
# Here the helper does nothing, and a starting `swtpm` first shuts down the
# previous one and waits for it to exit.
{ pkgs, ... }:
{
  virtualisation.tpm.package = pkgs.symlinkJoin {
    name = "swtpm-restartable";
    paths = [
      (pkgs.writeShellScriptBin "swtpm" ''
        ctrl= pidfile=
        for arg; do
          case $arg in
            type=unixio,path=*.ctrl) ctrl=''${arg#*path=} ;;
            file=*/pid) pidfile=''${arg#file=} ;;
          esac
        done
        if [ -S "$ctrl" ]; then
          old=$(${pkgs.coreutils}/bin/cat "$pidfile" 2>/dev/null)
          ${pkgs.swtpm}/bin/swtpm_ioctl --unix "$ctrl" -s 2>/dev/null
          # Bounded: the number of a process long gone may be in use again.
          for ((i = 0; i < 100; i++)); do
            kill -0 "$old" 2>/dev/null || break
            ${pkgs.coreutils}/bin/sleep 0.1
          done
        fi
        exec ${pkgs.swtpm}/bin/swtpm "$@"
      '')
      # The start script calls it for nothing but `--stop`.
      (pkgs.writeShellScriptBin "swtpm_ioctl" "")
    ];
    meta.mainProgram = "swtpm";
  };
}
