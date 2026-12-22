# SPDX-License-Identifier: Apache-2.0
#
# Python for a VM test script, after `pki-spire.nix`: the `pki-infra`
# intermediate and the per-node roles of `trust.nodeCerts` (design 4.4), as the
# ceremony would set them up.
{ pki }:
''
  def setup_pki_infra(node, bao, hosts):
      bao("secrets enable -path=pki-infra pki")
      bao("secrets tune -max-lease-ttl=8760h pki-infra")
      bao("write -field=csr pki-infra/intermediate/generate/internal"
          " common_name='test pki-infra' key_type=ec key_bits=384 > /root/infra.csr")
      node.succeed(
          "openssl x509 -req -in /root/infra.csr -CA ${pki}/root.pem -CAkey ${pki}/root.key"
          " -set_serial 1002 -sha384 -days 365 -extfile /root/int.ext -out /root/infra.pem"
      )
      node.succeed("cat /root/infra.pem ${pki}/root.pem > /root/infra.chain.pem")
      bao("write pki-infra/intermediate/set-signed certificate=@/root/infra.chain.pem")

      def role(name, common_name):
          bao(f"write pki-infra/roles/{name} allowed_domains={common_name}"
              " allow_bare_domains=true allow_subdomains=false allow_ip_sans=false"
              " key_type=ec key_bits=256 ttl=168h max_ttl=168h")

      role("spire-db-client", "spire-server")
      for host in hosts:
          role(f"node-{host}", host)
          node.succeed(
              f"printf 'path \"pki-infra/sign/node-{host}\" {{ capabilities = [\"update\"] }}\n"
              "path \"pki-infra/sign/spire-db-client\" { capabilities = [\"update\"] }\n'"
              f" > /root/node-{host}.hcl"
          )
          bao(f"policy write node-{host} /root/node-{host}.hcl")
          bao(f"write auth/cert/certs/node-{host} certificate=@${pki}/transport.pem"
              f" allowed_common_names={host} token_policies=node-{host}")
''
