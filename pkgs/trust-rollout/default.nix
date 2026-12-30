# SPDX-License-Identifier: Apache-2.0
#
# `trust-rollout`, the rollout gate of pull deployment (design 7.5). The gRPC
# stubs are generated from the `.proto` of the `comin` that runs on the node.
{
  lib,
  stdenvNoCC,
  python3,
  etcd,
  makeWrapper,
  protoDir,
  configFile,
}:
let
  python = python3.withPackages (p: [
    p.grpcio
    p.protobuf
  ]);
in
stdenvNoCC.mkDerivation {
  name = "trust-rollout";
  dontUnpack = true;
  nativeBuildInputs = [
    (python3.withPackages (p: [ p.grpcio-tools ]))
    makeWrapper
  ];
  buildPhase = ''
    mkdir stubs
    python -m grpc_tools.protoc --proto_path=${protoDir} \
      --python_out=stubs --grpc_python_out=stubs services.proto
  '';
  doCheck = true;
  checkPhase = ''
    TRUST_ROLLOUT=${./trust-rollout.py} PYTHONPATH=stubs \
      ${python}/bin/python3 ${./test_trust_rollout.py} -v
  '';
  installPhase = ''
    mkdir -p $out/lib $out/bin
    cp stubs/*.py ${./trust-rollout.py} $out/lib/
    mv $out/lib/*-trust-rollout.py $out/lib/trust-rollout.py
    makeWrapper ${python}/bin/python3 $out/bin/trust-rollout \
      --add-flags "$out/lib/trust-rollout.py --config ${configFile}" \
      --prefix PATH : ${lib.makeBinPath [ etcd ]}
  '';
}
