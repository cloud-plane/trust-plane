# SPDX-License-Identifier: Apache-2.0
#
# Python for a VM test script: the OpenBao side of SPIRE's UpstreamAuthority
# (design 4.4), as the ceremony would set it up. Defines
# `setup_pki_spire(node, host, allowed_names)`: a `pki-spire` intermediate
# under the offline root, and certificate authentication for the SPIRE server.
{ pki }:
''
  import json

  def setup_pki_spire(node, host, allowed_names):
      """Returns the unseal key and a command runner for further setup."""
      env = f"export BAO_ADDR=https://{host}:8200 BAO_CACERT=${pki}/root.pem; "

      def bao(cmd):
          return node.succeed(env + "bao " + cmd)

      init = json.loads(bao("operator init -key-shares=1 -key-threshold=1 -format=json"))
      bao(f"operator unseal {init['unseal_keys_b64'][0]}")
      env += f"export BAO_TOKEN={init['root_token']}; "
      bao("secrets enable -path=pki-spire pki")
      bao("secrets tune -max-lease-ttl=8760h pki-spire")
      bao("write -field=csr pki-spire/intermediate/generate/internal"
          " common_name='test pki-spire' key_type=ec key_bits=384 > /root/int.csr")
      node.succeed(
          "printf 'basicConstraints=critical,CA:TRUE,pathlen:1\\n"
          "keyUsage=critical,keyCertSign,cRLSign\\n' > /root/int.ext"
      )
      node.succeed(
          "openssl x509 -req -in /root/int.csr -CA ${pki}/root.pem -CAkey ${pki}/root.key"
          " -set_serial 1001 -sha384 -days 365 -extfile /root/int.ext -out /root/int.pem"
      )
      node.succeed("cat /root/int.pem ${pki}/root.pem > /root/int.chain.pem")
      bao("write pki-spire/intermediate/set-signed certificate=@/root/int.chain.pem")
      node.succeed(
          "printf 'path \"pki-spire/root/sign-intermediate\" { capabilities = [\"update\"] }'"
          " > /root/spire.hcl"
      )
      bao("policy write spire-server /root/spire.hcl")
      bao("auth enable cert")
      bao("write auth/cert/certs/spire-server certificate=@${pki}/transport.pem"
          f" allowed_common_names={allowed_names} token_policies=spire-server")
      return init["unseal_keys_b64"][0], bao
''
