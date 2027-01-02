# SPDX-License-Identifier: Apache-2.0
#
# Fleet builder. Turns a description of nodes into `nixosConfigurations` and a
# colmena hive definition. Used by this repo's reference fleet (`hosts/`) and
# exported as `lib.mkFleet` for downstream repositories.
{
  lib,
  self,
  inputs,
}:
{
  # Attrset: node name -> { address, modules ? [ ], tags ? [ ] }.
  # `modules` is where per-node hardware and site settings go.
  nodes,
  # Modules applied to every node (users, keys, bastion network, TLS paths...).
  extraModules ? [ ],
  system ? "x86_64-linux",
  # Bootstrap node of the OpenBao raft cluster; defaults to the first by name.
  bootstrapNode ? lib.head (lib.attrNames nodes),
  # The one node that writes the declared SPIRE entries (design 14.4), `null`
  # for none.
  spireReconcilerNode ? null,
  # Include `nixosModules.tier1` (shared Tier 1 baseline). Disable to supply
  # your own baseline.
  includeTier1Profile ? true,
  deployUser ? "deploy",
  # Pinned operator pool (`lib.mkOperatorTrust`). Non-null turns on the optional
  # operator listener on every Tier 1 node (design 12.9).
  operatorTrustFile ? null,
}:
let
  names = lib.attrNames nodes;
  nodeOf =
    name:
    {
      modules = [ ];
      tags = [ ];
    }
    // nodes.${name};

  modulesFor =
    name:
    [
      self.nixosModules.default
      inputs.lanzaboote.nixosModules.lanzaboote
      self.nixosModules.disk-layout
      self.nixosModules.pull
    ]
    ++ lib.optional includeTier1Profile self.nixosModules.tier1
    ++ [
      {
        networking.hostName = name;
        trust.tier1Nodes = names;
        trust.openbaoRoot.joinPeers = lib.optional (name != bootstrapNode) bootstrapNode;
        trust.spireDb.nodes = lib.mapAttrs (n: _: { ip = (nodeOf n).address; }) nodes;
      }
    ]
    ++ lib.optional (spireReconcilerNode == name) { trust.spire.reconciler.enable = true; }
    ++ lib.optional (operatorTrustFile != null) {
      trust.openbaoRoot.operatorListener = {
        enable = true;
        clientTrustFile = operatorTrustFile;
      };
    }
    ++ extraModules
    ++ (nodeOf name).modules;
in
assert lib.assertMsg (
  spireReconcilerNode == null || lib.elem spireReconcilerNode names
) "mkFleet: spireReconcilerNode ${toString spireReconcilerNode} is not one of the nodes";
{
  inherit names;

  nixosConfigurations = lib.genAttrs names (
    name:
    lib.nixosSystem {
      inherit system;
      modules = modulesFor name;
    }
  );

  # Pass to `colmena.lib.makeHive`.
  colmena = {
    meta.nixpkgs = import inputs.nixpkgs { inherit system; };
  }
  // lib.genAttrs names (name: {
    imports = modulesFor name;
    deployment = {
      targetHost = (nodeOf name).address;
      targetUser = deployUser;
      tags = [ "tier1" ] ++ (nodeOf name).tags;
    };
  });
}
