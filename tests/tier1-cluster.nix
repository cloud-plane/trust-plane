# SPDX-License-Identifier: Apache-2.0
#
# The Tier 1 profile from empty nodes to a working trust plane (design 4.5,
# 13.5): three nodes run `nixosModules.tier1`, and `admin` stands for the
# operators' workstation and for Tier 0. The order and the commands are those of
# docs/development/lab/tier1-init.md, with the shipped `trust-tls` and
# `trust-ops`.
#  - transport certificates from the offline CA, keys made on the node
#  - OpenBao is initialised once and unsealed by two operators' shares
#    (design 11 D, as in the lab; TPM unseal is `bao-cluster`)
#  - the configuration `lib.mkBaoConfig` renders is applied; OpenBao makes the
#    two datastore CAs, Tier 0 signs `pki-spire`, and `verify` is clean
#  - etcd, Patroni and SPIRE do not start before the datastore CAs are pinned
#  - with them, certificates are issued at the first try, etcd and Patroni form
#    and the three SPIRE servers share one datastore
#  - one node follows the entries declared in a repository on `admin`
#    (design 14) and all three servers hold them
#  - the rollout lock and the revision reports of pull deployment go over the
#    profile's TLS etcd; no site repository is there, deploying is `rollout`
#  - after all nodes crash, unsealing is the only manual step
#
# What differs from a host: no Secure Boot and no disk encryption (`secure-boot`,
# `disk-encryption`), and the datastore CAs are copied to the profile's default
# paths, where a site pins them in its configuration and deploys.
{ self, pkgs, ... }:
let
  lib = pkgs.lib;
  names = [
    "node1"
    "node2"
    "node3"
  ];
  pki = import ./lib/pki.nix {
    inherit pkgs;
    nodes = names;
  };
  trust-ops = pkgs.callPackage ../pkgs/trust-ops { };
  snakeoil = import ./lib/snakeoil-ssh.nix { inherit pkgs; };

  # What a downstream repository derives its roster and configuration from.
  fleet = self.lib.mkFleet {
    nodes = lib.genAttrs names (_: {
      address = "127.0.0.1";
    });
  };
  # The CA exists only at run time, so the script fills it in.
  baoConfig = self.lib.mkBaoConfig {
    inherit pkgs fleet;
    transportCa = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----";
  };
  inventory = self.lib.mkInventory {
    inherit pkgs fleet;
    rootOfTrust = "test";
    site = "test";
    env = "dev";
    threshold = 2;
    urlHost = name: _: name;
    # the script fills in the keys
    operators = lib.genAttrs [ "op1" "op2" "op3" ] (name: {
      role = "custodian";
      fingerprint = "0000000000000000000000000000000000000000";
      publicKey = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----";
      cardSerial = "T1-${lib.removePrefix "op" name}";
    });
  };

  # The test network also gives every name an IPv6 address, which the module's
  # IPv4 peer rules drop.
  ipv4Hosts =
    { nodes, lib, ... }:
    {
      networking.extraHosts = lib.mkForce (
        lib.concatStrings (lib.mapAttrsToList (name: n: "${n.networking.primaryIPAddress} ${name}\n") nodes)
      );
    };

  member =
    {
      config,
      nodes,
      lib,
      ...
    }:
    {
      imports = [
        self.inputs.lanzaboote.nixosModules.lanzaboote
        self.nixosModules.default
        ./lib/restartable-tpm.nix
        self.nixosModules.tier1
        ipv4Hosts
      ];

      # Pull deployment with the gate, over the profile's etcd and certificates.
      trust.pull = {
        enable = true;
        # no system is published there: only the declared SPIRE entries
        url = "ssh://git@admin/home/git/site.git";
        sshKeyFile = "/var/lib/trust/pull/key";
        knownHostsFile = "/var/lib/trust/pull/known_hosts";
        signers.sshKeys = [ snakeoil.snakeOilEd25519PublicKey ];
        cache = {
          url = "http://cache.invalid";
          publicKey = (import ./lib/pull-forge.nix { inherit pkgs; }).cachePublicKey;
        };
        rollout = {
          enable = true;
          reportSeconds = 5;
        };
      };

      # what `mkFleet { spireReconcilerNode = "node2"; }` adds
      trust.spire.reconciler.enable = config.networking.hostName == "node2";

      virtualisation.memorySize = 2048;
      virtualisation.diskSize = 2048;
      virtualisation.tpm.enable = true;

      # The test boots no signed image and has no encrypted volume.
      boot.lanzaboote.enable = lib.mkForce false;
      trust.diskEncryption.enable = lib.mkForce false;

      # Site data.
      trust.tpmUnseal.enable = false;
      trust.openbaoRoot.joinPeers = lib.optional (config.networking.hostName != "node1") "node1";
      trust.spireDb.nodes = lib.genAttrs names (n: {
        ip = nodes.${n}.networking.primaryIPAddress;
      });
      trust.adminAccess = {
        bastionSources = [ "192.168.1.1/32" ];
        users.alice = {
          role = "admin";
          sshKeys = [
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA test"
          ];
        };
      };

      environment.systemPackages = [ pkgs.jq ];
    };
in
pkgs.testers.runNixOSTest {
  name = "trust-tier1-cluster";

  nodes = {
    node1 = member;
    node2 = member;
    node3 = member;
    admin = {
      imports = [ ipv4Hosts ];
      virtualisation.memorySize = 1024;
      services.openssh.enable = true;
      users.users.git = {
        isNormalUser = true;
        openssh.authorizedKeys.keys = [ snakeoil.snakeOilEd25519PublicKey ];
      };
      environment.systemPackages = [
        trust-ops
        pkgs.git
        pkgs.gnupg
        pkgs.jq
        pkgs.openssl
      ];
    };
  };

  testScript =
    { nodes, ... }:
    let
      socket = nodes.node1.services.spire.server.settings.server.socket_path;
      domain = nodes.node1.trust.domain;
    in
    ''
      import base64
      import json

      members = [node1, node2, node3]
      NODES = "${lib.concatStringsSep " " names}".split()
      HEALTHY = "spire-server healthcheck -socketPath ${socket}"
      SHOW = "spire-server entry show -socketPath ${socket}"
      TLS = "/var/lib/trust/tls"
      SITE = "--manifest /root/roster.json"

      def put(node, path, text):
          data = base64.b64encode(text.encode()).decode()
          node.succeed(f"echo {data} | base64 -d > {path}")

      def token():
          return ("gpg --batch --quiet --pinentry-mode loopback --passphrase \"\" --homedir /root/op1"
                  " --decrypt /root/init/root-token.pgp 2>/dev/null")

      def bao(command, *args, expect=0):
          if command != "verify":
              args = ("--actor", "alice", *args)
          if command in ("apply", "verify"):
              args = ("--config", "/root/bao.json", *args)
          line = f"{token()} | trust-ops bao {command} {SITE} --node node1 "
          if command != "verify":
              line += "--audit-dir /root/audit "
          status, out = admin.execute(line + " ".join(args))
          assert status == expect, f"bao {command}: exit {status}, expected {expect}: {out}"
          return out

      def seal_status(node):
          return admin.succeed(f"trust-ops node seal-status {SITE} --node {node}")

      # `grep -c`, not `-q`: trust-ops fails if its reader exits early.
      def unseal(node):
          admin.wait_until_succeeds(
              f"trust-ops node seal-status {SITE} --node {node} | grep -c initialized=true",
              timeout=300,
          )
          for op in ("op1", "op2"):
              admin.succeed(
                  f"gpg --batch --quiet --pinentry-mode loopback --passphrase \"\" --homedir /root/{op}"
                  f" --decrypt /root/init/{op}.pgp 2>/dev/null"
                  f" | trust-ops unseal submit {SITE} --audit-dir /root/audit --node {node} --actor {op}"
              )
          admin.wait_until_succeeds(
              f"trust-ops node seal-status {SITE} --node {node} | grep -c sealed=false",
              timeout=300,
          )

      def datastore_formed():
          node1.wait_until_succeeds(
              "patronictl list -f json | jq -e '"
              '([.[] | select(.Role == "Leader" and .State == "running")] | length) == 1'
              ' and ([.[] | select(.Role != "Leader" and .State == "streaming")] | length) == 2'
              "'",
              timeout=600,
          )

      start_all()
      for n in members:
          n.wait_for_unit("multi-user.target")
      admin.wait_for_unit("multi-user.target")

      with subtest("transport certificates from the offline CA; keys stay on the node"):
          root = admin.succeed("cat ${pki}/root.pem")
          for n in members:
              put(n, "/root/root.pem", root)
              n.succeed("trust-tls install root < /root/root.pem")
              for kind, usage in (("server", "serverAuth"), ("client", "clientAuth")):
                  put(admin, "/root/node.csr", n.succeed(f"trust-tls csr {kind}"))
                  admin.succeed(
                      "printf 'basicConstraints=critical,CA:FALSE\\nkeyUsage=critical,digitalSignature\\n"
                      f"extendedKeyUsage={usage}\\nsubjectAltName=DNS:{n.name}\\n' > /root/node.ext"
                      " && openssl x509 -req -in /root/node.csr -CA ${pki}/transport.pem"
                      " -CAkey ${pki}/transport.key -CAcreateserial -CAserial /root/serial"
                      " -sha384 -days 90 -extfile /root/node.ext -out /root/node.pem"
                  )
                  chain = admin.succeed("cat /root/node.pem ${pki}/transport.pem")
                  put(n, "/root/chain.pem", chain)
                  # Valid from the second it is signed; a node's clock may lag it.
                  n.wait_until_succeeds(f"trust-tls install {kind} < /root/chain.pem", timeout=60)
              n.succeed("trust-tls status")
              n.succeed("systemctl reset-failed openbao && systemctl start openbao")
          for n in members:
              n.wait_for_open_port(8200)

      with subtest("initialise once; two operators unseal each node"):
          for i in (1, 2, 3):
              gpg = f"gpg --batch --pinentry-mode loopback --passphrase \"\" --homedir /root/op{i}"
              admin.succeed(f"mkdir -m 700 /root/op{i}")
              admin.succeed(f"{gpg} --quick-generate-key 'op {i} <op{i}@test.invalid>' ed25519 cert never 2>&1")
              fpr = admin.succeed(f"{gpg} --list-keys --with-colons | awk -F: '/^fpr/{{print $10; exit}}'").strip()
              admin.succeed(f"{gpg} --quick-add-key {fpr} cv25519 encr never 2>&1")
              admin.succeed(f"{gpg} --armor --export {fpr} > /root/pub{i}.asc && echo {fpr} > /root/fpr{i}")
          admin.succeed(
              "jq --rawfile ca ${pki}/root.pem"
              " --rawfile a1 /root/pub1.asc --rawfile a2 /root/pub2.asc --rawfile a3 /root/pub3.asc"
              " --arg f1 $(cat /root/fpr1) --arg f2 $(cat /root/fpr2) --arg f3 $(cat /root/fpr3)"
              " '.api_ca_pem = $ca | .operators |= map((.name | ltrimstr(\"op\")) as $i"
              " | .fingerprint = $ARGS.named[\"f\" + $i] | .public_key_armor = $ARGS.named[\"a\" + $i])'"
              " ${inventory.file} > /root/roster.json"
          )
          assert "initialized=false" in seal_status("node1")
          admin.succeed(
              f"trust-ops ceremony init {SITE} --no-custodians --node node1 --audit-dir /root/audit"
              " --actor alice --out-dir /root/init --root-token-recipient op1"
          )
          for n in NODES:
              unseal(n)

      with subtest("the declared configuration is applied"):
          admin.succeed(
              "jq --rawfile ca ${pki}/transport.pem"
              " '(.objects[] | select(has(\"certificate\")) | .certificate) = ($ca | rtrimstr(\"\\n\"))'"
              " ${baoConfig.file} > /root/bao.json"
          )
          # Clean: a CA is only missed once `issuers` declares it.
          bao("apply")

      with subtest("OpenBao makes the datastore CAs; Tier 0 signs pki-spire"):
          for mount in ("pki-etcd", "pki-db"):
              put(admin, f"/root/{mount}.pem", bao("generate-ca", "--mount", mount))
          put(admin, "/root/spire.csr", bao("csr", "--mount", "pki-spire"))
          admin.succeed(
              "printf 'basicConstraints=critical,CA:TRUE,pathlen:1\\nkeyUsage=critical,keyCertSign,cRLSign\\n'"
              " > /root/int.ext && openssl x509 -req -in /root/spire.csr -CA ${pki}/root.pem"
              " -CAkey ${pki}/root.key -CAcreateserial -CAserial /root/serial -sha384 -days 365"
              " -extfile /root/int.ext -out /root/pki-spire.pem"
          )
          bao("import-signed", "--mount", "pki-spire", "/root/pki-spire.pem")
          admin.succeed(
              "jq --rawfile e /root/pki-etcd.pem --rawfile d /root/pki-db.pem --rawfile s /root/pki-spire.pem"
              " '.issuers = {\"pki-etcd\": $e, \"pki-db\": $d, \"pki-spire\": $s}' /root/bao.json"
              " > /root/pinned.json && mv /root/pinned.json /root/bao.json"
          )
          bao("verify")

      with subtest("without the pinned CAs the datastore does not start"):
          for n in members:
              n.fail("systemctl is-active etcd.service")
              n.fail("systemctl is-active patroni.service")
              n.fail(HEALTHY)

      with subtest("with them, every node gets its certificates at the first try"):
          for mount in ("pki-etcd", "pki-db"):
              certificate = admin.succeed(f"cat /root/{mount}.pem")
              for n in members:
                  put(n, f"{TLS}/{mount}.pem", certificate)
          for n in members:
              n.succeed("systemctl reset-failed trust-certs-renew")
              n.succeed("systemctl start trust-certs-renew")

      with subtest("etcd and Patroni form"):
          # all three before waiting: etcd has no quorum alone
          for n in members:
              n.succeed("systemctl reset-failed etcd patroni")
              n.succeed("systemctl start --no-block etcd patroni")
          datastore_formed()

      with subtest("the three SPIRE servers share the datastore"):
          leader = node1.succeed(
              "patronictl list -f json | jq -r '.[] | select(.Role == \"Leader\") | .Member'"
          ).strip()
          {n.name: n for n in members}[leader].succeed(
              "runuser -u patroni -- psql -h /run/patroni-pg -U postgres"
              " -c 'CREATE ROLE spire LOGIN' -c 'CREATE DATABASE spire OWNER spire'"
          )
          for n in members:
              n.succeed("systemctl reset-failed spire-server && systemctl restart --no-block spire-server")
          for n in members:
              n.wait_until_succeeds(HEALTHY, timeout=600)
          node1.succeed(
              "spire-server entry create -socketPath ${socket} -selector unix:user:before"
              " -parentID spiffe://${domain}/test -spiffeID spiffe://${domain}/before"
          )
          assert "spiffe://${domain}/before" in node3.succeed(SHOW)

      with subtest("one node writes the declared entries; every server holds them"):
          entry = {
              "name": "node-iam",
              "spiffe_id": "spiffe://${domain}/node/iam",
              "parent_id": "spiffe://${domain}/spire/server",
              "selectors": ["x509pop:subject:cn:iam"],
          }
          put(admin, "/root/entries.json", json.dumps({"trust_domain": "${domain}", "entries": [entry]}))
          admin.succeed(
              "install -m 0600 ${snakeoil.snakeOilEd25519PrivateKey} /root/signer",
              "git init -q --bare -b main /home/git/site.git && chown -R git: /home/git/site.git",
              "git config --global user.name ci && git config --global user.email ci@forge",
              "git config --global safe.directory '*'",
              "git init -q -b main /root/site && mkdir /root/site/spire",
              "cp /root/entries.json /root/site/spire/${domain}.json && git -C /root/site add spire",
              "git -C /root/site -c gpg.format=ssh -c user.signingkey=/root/signer"
              " -c commit.gpgsign=true commit -q -m declare",
              "git -C /root/site push -q /home/git/site.git HEAD:main",
          )
          host_key = admin.succeed("cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub").strip()
          node2.succeed("install -D -m 0600 ${snakeoil.snakeOilEd25519PrivateKey} /var/lib/trust/pull/key")
          put(node2, "/var/lib/trust/pull/known_hosts", f"admin {host_key}\n")
          # the timer's next run, not one that the test starts
          for n in (node1, node3):
              n.wait_until_succeeds(f"{SHOW} -entryID git.node-iam", timeout=300)

      # Design 13.5: the pinned file holds both CAs for a while, the signer first.
      MOUNTS = ("pki-etcd", "pki-db")
      cas = {m: {"old": admin.succeed(f"cat /root/{m}.pem").strip() + "\n"} for m in MOUNTS}

      # Commit and deploy: a new CA file in the store changes the units that
      # read it, and they restart. One node at a time.
      def declare(*generations):
          for m in MOUNTS:
              put(admin, f"/root/{m}.pem", "".join(cas[m][g] for g in generations))
          admin.succeed(
              "jq --rawfile e /root/pki-etcd.pem --rawfile d /root/pki-db.pem"
              " '.issuers += {\"pki-etcd\": $e, \"pki-db\": $d}' /root/bao.json"
              " > /root/pinned.json && mv /root/pinned.json /root/bao.json"
          )

      def deploy():
          for n in members:
              for m in MOUNTS:
                  put(n, f"{TLS}/{m}.pem", admin.succeed(f"cat /root/{m}.pem"))
              n.succeed("systemctl restart etcd patroni spire-server")
              datastore_formed()
              n.wait_until_succeeds(HEALTHY, timeout=600)

      with subtest("the datastore CAs are replaced while SPIRE keeps writing"):
          writer = (
              "i=0; while :; do i=$((i+1)); spire-server entry create -socketPath ${socket}"
              " -selector unix:user:w$i -parentID spiffe://${domain}/test"
              " -spiffeID spiffe://${domain}/w$i > /dev/null 2>&1 && date +%s >> /root/writes;"
              " sleep 1; done"
          )
          put(node1, "/root/writer.sh", writer)
          node1.succeed(
              "systemd-run --unit=writer -p Environment=PATH=/run/current-system/sw/bin"
              " bash /root/writer.sh"
          )
          node1.wait_until_succeeds("test -s /root/writes")

          # 1. both trusted, the old one signs
          for m in MOUNTS:
              cas[m]["new"] = bao("generate-ca", "--mount", m, "--next").strip() + "\n"
          declare("old", "new")
          bao("verify")
          deploy()
          for n in members:
              n.succeed("trust-node-certs check")

          # 2. the new one signs, both trusted
          declare("new", "old")
          drift = bao("verify", expect=2)
          assert "pki-db/config/issuers (default)" in drift, drift
          deploy()
          bao("apply")
          for n in members:
              n.fail("trust-node-certs check")
              n.succeed("TRUST_CERT_RENEW_PERCENT=100 trust-node-certs renew")
              n.succeed("trust-node-certs check")
          datastore_formed()

          # 3. the old one is destroyed
          declare("new")
          deploy()
          drift = bao("verify", expect=2)
          retired = [
              line.split()[1]
              for line in drift.splitlines()
              if line.startswith("unknown")
          ]
          assert len(retired) == 4, drift
          bao("apply", *[arg for i in retired for arg in ("--prune", i)])
          bao("verify")

          node1.succeed("systemctl stop writer")
          writes = [int(t) for t in node1.succeed("cat /root/writes").split()]
          gap = max(b - a for a, b in zip(writes, writes[1:]))
          print(f"{len(writes)} writes, longest gap {gap}s")
          assert gap < 120, f"writes stopped for {gap}s"
          for n in members:
              n.succeed("trust-node-certs expiry")
              n.fail("TRUST_CA_WARN_DAYS=400 trust-node-certs expiry")

      with subtest("the rollout gate's health check follows the cluster"):
          node2.succeed("${nodes.node2.trust.pull.rollout.healthCommand}")
          node3.succeed("systemctl stop patroni")
          node2.wait_until_fails("${nodes.node2.trust.pull.rollout.healthCommand}", timeout=120)
          node3.succeed("systemctl start --no-block patroni")
          node2.wait_until_succeeds("${nodes.node2.trust.pull.rollout.healthCommand}", timeout=600)

      with subtest("the rollout lock and the reports go over TLS etcd"):
          node1.succeed("trust-rollout lock alice")
          node2.succeed("trust-rollout status | grep -qx manual:alice")
          node2.fail("trust-rollout lock bob")
          node3.succeed("trust-rollout unlock")
          node1.succeed("trust-rollout status | grep -qx free")
          for name in NODES:
              node1.wait_until_succeeds(f"trust-rollout revisions | grep -q '^{name} '", timeout=120)

      with subtest("after all nodes crash, unsealing is the only manual step"):
          for n in members:
              n.succeed("sync")
          for n in members:
              n.crash()
          for n in members:
              n.start()
          for n in members:
              n.wait_for_unit("openbao.service")
              n.wait_for_open_port(8200)
          for n in NODES:
              unseal(n)
          datastore_formed()
          for n in members:
              n.wait_until_succeeds(HEALTHY, timeout=600)
          assert "spiffe://${domain}/before" in node2.succeed(SHOW)
          bao("verify")
    '';
}
