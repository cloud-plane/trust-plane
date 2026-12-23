# SPDX-License-Identifier: Apache-2.0
#
# The lab's ceremony machine: an offline host that passes the tool's host check,
# the shipped `trust-ops-tier0`, one reader and four virtual cards
# (docs/development/lab/tier0.md). The `lab-ceremony` VM and the VM test of the
# same name are this module. The cards are test-only: their keys are files.
{
  lib,
  pkgs,
  ...
}:
let
  virtualCard = pkgs.callPackage ../../pkgs/virtual-card { };
  tier0 = pkgs.callPackage ../../pkgs/trust-ops { crate = "trust-ops-tier0"; };
  python = pkgs.python3.withPackages (p: [
    p.pyscard
    p.cryptography
  ]);
  # AES-256, the same on all four: a lab value, typed at the ceremony's prompts
  managementKey = lib.concatStrings (lib.genList (_: "5a") 32);

  card = pkgs.writeShellApplication {
    name = "card";
    text = builtins.readFile ./card.sh;
  };
  custodians = pkgs.writeShellApplication {
    name = "lab-custodians";
    runtimeInputs = [
      card
      python
      pkgs.gnupg
      pkgs.jq
      pkgs.procps
    ];
    runtimeEnv = {
      PROVISION = "${./provision.py}";
      SET_KEY = "${./set-key.py}";
      MANAGEMENT_KEY = managementKey;
    };
    text = builtins.readFile ./custodians.sh;
  };
  manifest = pkgs.writeShellApplication {
    name = "lab-manifest";
    runtimeInputs = [ pkgs.jq ];
    text = builtins.readFile ./manifest.sh;
  };
in
{
  imports = [ ../../pkgs/virtual-card/pcscd.nix ];

  # --- the offline host (design 12.1) -------------------------------------
  networking.useDHCP = false;
  boot.kernel.sysctl."kernel.yama.ptrace_scope" = 2;
  systemd.coredump.enable = false;
  security.pam.loginLimits = [
    {
      domain = "*";
      item = "core";
      type = "hard";
      value = "0";
    }
  ];
  swapDevices = lib.mkForce [ ];

  # --- the officer ---------------------------------------------------------
  # not root: the tool treats a root run as production
  users.users.officer = {
    isNormalUser = true;
    password = "";
  };
  services.getty.autologinUser = "officer";
  security.polkit.enable = true;
  security.polkit.extraConfig = ''
    polkit.addRule(function (action, subject) {
      if (subject.user != "officer") return;
      if (action.id.indexOf("org.debian.pcsc-lite.") == 0) return polkit.Result.YES;
      if (action.id == "org.freedesktop.systemd1.manage-units" &&
          action.lookup("unit").indexOf("virtual-card@") == 0) return polkit.Result.YES;
      // shutting down cleanly: the cards are files, and a killed machine
      // loses what is not yet on disk
      if (action.id == "org.freedesktop.login1.power-off") return polkit.Result.YES;
    });
  '';

  # --- the cards -------------------------------------------------------------
  systemd.services."virtual-card@" = {
    after = [ "pcscd.service" ];
    requires = [ "pcscd.service" ];
    serviceConfig = {
      ExecStart = "${virtualCard}/bin/virtual-card c0ffee0%i /var/lib/virtual-cards/%i.card";
      Restart = "on-failure";
      RestartSec = 1;
    };
  };

  environment.systemPackages = [
    card
    custodians
    manifest
    pkgs.gnupg
    pkgs.jq
    pkgs.openssl
    pkgs.tmux
    tier0
  ];
}
