# SPDX-License-Identifier: Apache-2.0
#
# Operator trust pool for the optional operator listener (design 12.9). Renders
# the roster's pinned operator certificates into one PEM file for
# `trust.openbaoRoot.operatorListener.clientTrustFile`.
#
# The roster pins each enrolled operator by `operator_cert_sha256` (sha256 of
# the DER certificate, as `openssl x509 -fingerprint -sha256` prints it, hex,
# colons optional). The certificates themselves are public and live next to the
# roster; this build refuses to produce a pool in which any certificate does
# not match its pin, so a swapped or stale file cannot widen the trust set.
# An operator without a pin is not enrolled yet and is left out of the pool.
{ lib }:
{
  pkgs,
  # The roster/manifest: a path to its JSON (read at evaluation time, so a
  # checked-in file, not a derivation output, which would be import from
  # derivation and cannot be evaluated by `nix flake check --no-build`), or
  # the already-parsed attrset.
  manifest,
  # Attrset: operator name -> path to that operator's PEM certificate.
  certs,
}:
let
  roster =
    if builtins.isAttrs manifest then manifest else builtins.fromJSON (builtins.readFile manifest);
  pinned = lib.filter (o: (o.operator_cert_sha256 or null) != null) roster.operators;
  missing = lib.filter (o: !(certs ? ${o.name})) pinned;
  extra = lib.filter (n: !(lib.any (o: o.name == n) pinned)) (lib.attrNames certs);
  normalise = s: lib.toLower (lib.replaceStrings [ ":" ] [ "" ] s);
in
assert lib.assertMsg (pinned != [ ])
  "mkOperatorTrust: the roster pins no operator certificate; an empty pool would lock every operator out";
assert lib.assertMsg (missing == [ ])
  "mkOperatorTrust: no certificate supplied for pinned operator(s): ${
    lib.concatMapStringsSep ", " (o: o.name) missing
  }";
assert lib.assertMsg (extra == [ ])
  "mkOperatorTrust: certificate supplied for operator(s) without a roster pin: ${lib.concatStringsSep ", " extra}";
pkgs.runCommand "operator-clients.pem"
  {
    nativeBuildInputs = [ pkgs.openssl ];
    pins = lib.concatMapStringsSep "\n" (
      o: "${o.name} ${normalise o.operator_cert_sha256} ${certs.${o.name}}"
    ) pinned;
    passAsFile = [ "pins" ];
  }
  ''
    : > "$out"
    n=0
    # `|| [ -n "$name" ]`: passAsFile leaves no newline after the last line.
    while read -r name pin cert || [ -n "$name" ]; do
      got=$(openssl x509 -in "$cert" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
      if [ "$got" != "$pin" ]; then
        echo "operator $name: certificate sha256 $got does not match roster pin $pin" >&2
        exit 1
      fi
      # Leaf pinning only: a CA certificate here would trust everything it signs.
      if openssl x509 -in "$cert" -noout -text | grep -q 'CA:TRUE'; then
        echo "operator $name: certificate is a CA; pin the leaf" >&2
        exit 1
      fi
      openssl x509 -in "$cert" >> "$out"
      n=$((n + 1))
    done < "$pinsPath"
    [ "$n" = "$(grep -c . "$pinsPath")" ] || { echo "not every pin was checked" >&2; exit 1; }
  ''
