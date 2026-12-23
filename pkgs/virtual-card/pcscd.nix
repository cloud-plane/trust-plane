# SPDX-License-Identifier: Apache-2.0
#
# `pcscd` with `vpcd`, the reader a virtual card connects to. Test and lab only.
{
  config,
  lib,
  pkgs,
  ...
}:
{
  services.pcscd = {
    enable = true;
    # vpcd is not hotpluggable and installs outside `pcsc/drivers`, so it
    # is named by a reader configuration instead of `plugins`. Spelled out:
    # reading the package's own file would build it during evaluation, which
    # `nix flake check --no-build` cannot do
    readerConfigs = [
      ''
        FRIENDLYNAME "Virtual PCD"
        DEVICENAME   /dev/null:0x8C7B
        LIBPATH      ${pkgs.vsmartcard-vpcd}/var/lib/pcsc/drivers/serial/libifdvpcd.so
        CHANNELID    0x8C7B
      ''
    ];
  };
  # without `-x`: the virtual card's connection does not count as a client,
  # so an idle pcscd would exit under it
  systemd.services.pcscd = {
    wantedBy = [ "multi-user.target" ];
    serviceConfig.ExecStart = lib.mkForce [
      ""
      "${lib.getExe config.services.pcscd.package} -f -c /etc/reader.conf"
    ];
  };
}
