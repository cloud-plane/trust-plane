# SPDX-License-Identifier: Apache-2.0
#
# Python for a VM test script, after `pki-spire.nix`: the two CAs of the SPIRE
# datastore and the per-node roles of `trust.nodeCerts` (design 4.4, 13.5).
# `pki-etcd` and `pki-db` are self-signed in OpenBao: nothing but the site's own
# CA is a trust anchor of its etcd or PostgreSQL.
{ pki }:
''
  def datastore_ca(bao, mount):
      """A self-signed CA in its own mount; returns its certificate."""
      bao(f"secrets enable -path={mount} pki")
      bao(f"secrets tune -max-lease-ttl=8760h {mount}")
      return bao(f"write -field=certificate {mount}/root/generate/internal"
                 f" common_name='test {mount}' key_type=ec key_bits=384"
                 " max_path_length=0 ttl=8760h")

  def datastore_role(bao, mount, name, common_name):
      bao(f"write {mount}/roles/{name} allowed_domains={common_name}"
          " allow_bare_domains=true allow_subdomains=false allow_ip_sans=false"
          " key_type=ec key_bits=256 ttl=168h max_ttl=168h")

  def setup_datastore_access(node, bao, hosts):
      """The roles and logins with which each node gets its certificates."""
      datastore_role(bao, "pki-db", "spire-db-client", "spire-server")
      for host in hosts:
          rules = ""
          for path in [f"pki-etcd/sign/node-{host}", f"pki-db/sign/node-{host}",
                       "pki-db/sign/spire-db-client"]:
              rules += f'path "{path}" {{ capabilities = ["update"] }}\n'
          for mount in ["pki-etcd", "pki-db"]:
              datastore_role(bao, mount, f"node-{host}", host)
          data = base64.b64encode(rules.encode()).decode()
          node.succeed(f"echo {data} | base64 -d > /root/node-{host}.hcl")
          bao(f"policy write node-{host} /root/node-{host}.hcl")
          bao(f"write auth/cert/certs/node-{host} certificate=@${pki}/transport.pem"
              f" allowed_common_names={host} token_policies=node-{host}")
''
