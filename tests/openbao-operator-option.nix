# SPDX-License-Identifier: Apache-2.0
#
# Operator-listener option of the root OpenBao module (design 12.9), checked
# by evaluating the module and asserting the rendered OpenBao configuration --
# no VM, no KVM. The listener behaviour itself (a client certificate enforced
# while sealed, pinned leaves, a CA pool) is proven against a real OpenBao by
# `bao-operator-listener`; this check pins that the module renders that shape,
# and only when asked:
#
#  - off by default: no `operator` listener, no extra credential or port;
#  - enabled with a trust pool: a second TCP listener on its own API and cluster
#    ports with `tls_require_and_verify_client_cert`, its client trust file
#    delivered as a systemd credential, TLS 1.3 only, ports in the firewall;
#  - the ordinary `api` listener never demands a client certificate, so nodes,
#    SPIRE and CI and the baseline `init`/`unseal` path are unchanged;
#  - enabling it without a trust pool is an assertion failure, not a silently
#    open listener.
{
  self,
  lib,
  pkgs,
  ...
}:
let
  base = {
    networking.hostName = "node1";
    system.stateVersion = "25.11";
    trust.openbaoRoot = {
      enable = true;
      openFirewall = true;
      tls = {
        certFile = "/etc/trust/node.pem";
        keyFile = "/etc/trust/node.key";
        caFile = "/etc/trust/ca.pem";
      };
    };
  };
  evalWith =
    extra:
    (pkgs.nixos {
      imports = [
        self.nixosModules.default
        base
        extra
      ];
    }).config;

  off = evalWith { };
  on = evalWith {
    trust.openbaoRoot.operatorListener = {
      enable = true;
      clientTrustFile = pkgs.writeText "operators.pem" "pinned operator certificates";
    };
  };
  noPool = evalWith { trust.openbaoRoot.operatorListener.enable = true; };

  summary = cfg: {
    listeners = cfg.services.openbao.settings.listener;
    credentials = cfg.systemd.services.openbao.serviceConfig.LoadCredential;
    ports = cfg.networking.firewall.allowedTCPPorts;
  };
  poolAssertionFails =
    cfg:
    lib.any (
      a: !a.assertion && lib.hasPrefix "trust.openbaoRoot.operatorListener" a.message
    ) cfg.assertions;
in
pkgs.runCommand "trust-openbao-operator-option"
  {
    nativeBuildInputs = [ pkgs.jq ];
    offJson = builtins.toJSON (summary off);
    onJson = builtins.toJSON (summary on);
    offAsserts = builtins.toJSON (poolAssertionFails off);
    onAsserts = builtins.toJSON (poolAssertionFails on);
    noPoolAsserts = builtins.toJSON (poolAssertionFails noPool);
  }
  ''
    mkdir -p "$out"
    echo "$offJson" > off.json
    echo "$onJson" > on.json

    echo "== off by default =="
    jq -e '.listeners | has("operator") | not' off.json
    jq -e '(.credentials | map(startswith("operator-clients.pem")) | any) | not' off.json
    jq -e '(.ports | index(8210)) == null and (.ports | index(8211)) == null' off.json
    [ "$offAsserts" = false ]

    echo "== enabled: second listener requiring a client certificate =="
    jq -e '.listeners.operator
      | .type == "tcp"
        and .address == "0.0.0.0:8210"
        and .cluster_address == "0.0.0.0:8211"
        and .tls_require_and_verify_client_cert == true
        and .tls_min_version == "tls13"
        and .tls_client_ca_file == "/run/credentials/openbao.service/operator-clients.pem"' on.json
    jq -e '.credentials | map(select(startswith("operator-clients.pem:"))) | length == 1' on.json
    jq -e '.ports | index(8210) != null and index(8211) != null' on.json
    [ "$onAsserts" = false ]

    echo "== the ordinary API listener never demands a client certificate =="
    for f in off on; do
      jq -e '.listeners.api | has("tls_require_and_verify_client_cert") | not' $f.json
      jq -e '.listeners.api.address == "0.0.0.0:8200"' $f.json
    done

    echo "== enabled without a trust pool is an assertion failure =="
    [ "$noPoolAsserts" = true ]

    echo "openbao-operator-option: PASS" > "$out/SUMMARY"
  ''
