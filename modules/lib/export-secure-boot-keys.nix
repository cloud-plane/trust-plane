# SPDX-License-Identifier: Apache-2.0
#
# `export-secure-boot-keys ESP`: the key files `systemd-boot` enrols into
# firmware in setup mode (design 4.3), from the node's `sbctl` keys. Which vendor
# keys go with them follows lanzaboote's `autoEnrollKeys` options; its service is
# not used, as it would only write these files one boot later.
{
  lib,
  pkgs,
  vendor,
}:
let
  args = lib.cli.toCommandLineShellGNU { } {
    export = "auth";
    microsoft = vendor.includeMicrosoftKeys;
    firmware-builtin = vendor.includeFirmwareBuiltinKeys;
    tpm-eventlog = vendor.includeChecksumsFromTPM;
    yes-this-might-brick-my-machine = vendor.allowBrickingMyMachine;
  };
in
pkgs.writeShellApplication {
  name = "export-secure-boot-keys";
  runtimeInputs = [
    pkgs.coreutils
    pkgs.sbctl
  ];
  text = ''
    dir=$(mktemp -d)
    trap 'rm -rf "$dir"' EXIT
    cd "$dir"
    sbctl enroll-keys ${args}
    install -D -t "$1/loader/keys/auto" PK.auth KEK.auth db.auth
  '';
}
