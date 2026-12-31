# SPDX-License-Identifier: Apache-2.0
#
# The rollout gate of pull deployment (design 7.5): `trust-rollout` confirms a
# pending generation on one node at a time. Two nodes follow one site
# repository; `forge` also runs the etcd that holds the lock. The "cluster" is
# healthy while /var/lib/unhealthy does not exist.
#  - nobody deploys while another holds the lock
#  - an unhealthy cluster is not touched and the lock is given back
#  - a node unhealthy after its switch keeps the lock, which stops the other
#  - a restarted `trust-rollout` resumes the check and releases the lock
#  - a failed switch keeps the lock until a deployer clears it
#  - each node reports its commit and closures to etcd; one that does not reach
#    the head of `main` in time alerts, whatever the reason, and so do its peers
#    when it stops reporting, or never has
#
# The unit has no TLS here; the Tier 1 etcd and health check are exercised by
# `tier1-cluster`.
{ self, pkgs, ... }:
let
  forge = import ./lib/pull-forge.nix { inherit pkgs; };
  inherit (forge) snakeoil cacheSecretKey cachePublicKey;

  # The site's "system" records its version. `sick` leaves the node unhealthy,
  # `broken` fails to switch.
  siteFlake = pkgs.writeText "flake.nix" ''
    {
      outputs = _:
      let
        input = path: builtins.appendContext path { "''${path}" = { path = true; }; };
        bash = input "${pkgs.bash}";
        coreutils = input "${pkgs.coreutils}";
        system = node: {
          config = {
            services.comin.machineId = null;
            system.build.toplevel = derivation {
              name = "site-system-''${node}-@VERSION@";
              system = "${pkgs.stdenv.hostPlatform.system}";
              allowSubstitutes = false;
              builder = "''${bash}/bin/bash";
              args = [
                "-c"
                "PATH=''${coreutils}/bin; mkdir -p $out/bin; printf '#!''${bash}/bin/bash\\ncase @VERSION@ in broken*) exit 1 ;; sick*) ${pkgs.coreutils}/bin/touch /var/lib/unhealthy ;; esac\\n${pkgs.coreutils}/bin/ln -sfn $(${pkgs.coreutils}/bin/dirname $(${pkgs.coreutils}/bin/dirname $0)) /var/lib/current\\necho @VERSION@ > /var/lib/deployed\\n' > $out/bin/switch-to-configuration; chmod +x $out/bin/switch-to-configuration; :"
              ];
            };
          };
        };
      in
      {
        nixosConfigurations.node1 = system "node1";
        nixosConfigurations.node2 = system "node2";
      };
    }
  '';

  node = {
    imports = [ self.nixosModules.pull ];
    virtualisation.writableStore = true;
    virtualisation.memorySize = 2048;
    trust.pull = {
      enable = true;
      url = "ssh://git@forge/home/git/site.git";
      sshKeyFile = "/var/lib/pull/key";
      knownHostsFile = "/var/lib/pull/known_hosts";
      signers.sshKeys = [ snakeoil.snakeOilEd25519PublicKey ];
      cache = {
        url = "http://forge";
        publicKey = cachePublicKey;
      };
      pollSeconds = 5;
      rollout = {
        enable = true;
        etcd.endpoints = [ "http://forge:2379" ];
        healthCommand = "${pkgs.writeShellScript "healthy" "test ! -e /var/lib/unhealthy"}";
        healthTimeoutSeconds = 30;
        reportSeconds = 5;
        staleAfterSeconds = 40;
        peers = [
          "node1"
          "node2"
        ];
        # the stand-in "system" cannot become /run/current-system
        runningSystem = "/var/lib/current";
      };
    };
  };
in
pkgs.testers.runNixOSTest {
  name = "trust-rollout";

  nodes = {
    forge = {
      imports = [ forge.module ];
      services.etcd = {
        enable = true;
        listenClientUrls = [ "http://0.0.0.0:2379" ];
        advertiseClientUrls = [ "http://forge:2379" ];
      };
      networking.firewall.allowedTCPPorts = [ 2379 ];
    };
    node1 = node;
    node2 = node;
  };

  testScript = ''
    REPO = "git -C /root/site"

    def commit(version):
        forge.succeed(f"sed 's/@VERSION@/{version}/g' ${siteFlake} > /root/site/flake.nix")
        forge.succeed(f"{REPO} add flake.nix && {REPO} commit -q -m {version}")
        for name in ("node1", "node2"):
            forge.succeed(
                "cd /root/site && out=$(nix build --no-link --print-out-paths "
                f"'.#nixosConfigurations.{name}.config.system.build.toplevel') && "
                "nix copy --to 'file:///srv/cache?secret-key=/root/cache.key' $out"
            )
        forge.succeed(f"{REPO} push -q /home/git/site.git HEAD:main")
        return forge.succeed(f"{REPO} rev-parse HEAD").strip()

    def deployed(node, version):
        return node.execute(f"grep -qx {version} /var/lib/deployed")[0] == 0

    def wait_deployed(node, version):
        node.wait_until_succeeds(f"grep -qx {version} /var/lib/deployed", timeout=240)

    def pending(node):
        node.wait_until_succeeds(
            "comin confirmation show | grep -q 'needed for deploying'", timeout=240
        )

    def lock_is(holder):
        node1.wait_until_succeeds(f"trust-rollout status | grep -qx '{holder}'", timeout=240)

    def wait_one(version):
        """One node has switched and holds the lock, the other waits."""
        for _ in range(240):
            done = [n for n in (node1, node2) if deployed(n, version)]
            if done:
                break
            node1.sleep(1)
        assert len(done) == 1, f"deployed {version}: {[n.name for n in done]}"
        holder = done[0]
        return holder, node2 if holder is node1 else node1

    start_all()
    forge.wait_for_unit("sshd.service")
    forge.wait_for_unit("nginx.service")
    forge.wait_for_unit("etcd.service")

    with subtest("site: repository, signer and cache"):
        forge.succeed(
            "install -m 0600 ${snakeoil.snakeOilEd25519PrivateKey} /root/signer",
            "echo '${cacheSecretKey}' > /root/cache.key",
            "git config --global user.name ci && git config --global user.email ci@forge",
            "git config --global safe.directory '*'",
            "git config --global gpg.format ssh",
            "git config --global user.signingkey /root/signer",
            "git config --global commit.gpgsign true",
            "git init -q --bare -b main /home/git/site.git && chown -R git: /home/git/site.git",
            "git init -q -b main /root/site",
            "mkdir -p /srv/cache",
        )
        for n in (node1, node2):
            n.succeed(
                "install -d -m 0700 /var/lib/pull",
                "install -m 0600 ${snakeoil.snakeOilEd25519PrivateKey} /var/lib/pull/key",
                "ssh-keyscan -t ed25519 forge > /var/lib/pull/known_hosts",
            )
            n.wait_for_unit("trust-rollout.service")
            n.succeed("grep -qx X-RestartIfChanged=false /etc/systemd/system/trust-rollout.service")

    with subtest("nobody deploys while another holds the lock"):
        # a hold by hand is not a node's own, even under a node's name
        node1.succeed("trust-rollout lock node1")
        node1.fail("trust-rollout lock bob")
        commit("v1")
        for n in (node1, node2):
            pending(n)
        node1.sleep(15)
        assert not deployed(node1, "v1") and not deployed(node2, "v1")
        lock_is("manual:node1")
        node1.succeed("trust-rollout unlock")
        for n in (node1, node2):
            wait_deployed(n, "v1")
        lock_is("free")

    with subtest("an unhealthy cluster is not touched"):
        for n in (node1, node2):
            n.succeed("touch /var/lib/unhealthy")
        commit("v2")
        for n in (node1, node2):
            n.wait_until_succeeds(
                "journalctl -u trust-rollout | grep -qF 'cluster unhealthy, not deploying'",
                timeout=240,
            )
            assert not deployed(n, "v2")
        lock_is("free")
        for n in (node1, node2):
            n.succeed("rm /var/lib/unhealthy")
        for n in (node1, node2):
            wait_deployed(n, "v2")
        lock_is("free")

    with subtest("a node unhealthy after its switch keeps the lock"):
        commit("sick")
        holder, other = wait_one("sick")
        holder.wait_until_succeeds(
            "journalctl -u trust-rollout -p err | grep -qF 'ALERT: the rollout lock stays held'",
            timeout=240,
        )
        pending(other)
        assert not deployed(other, "sick")
        lock_is(holder.name)

    with subtest("a restarted trust-rollout resumes the check and releases"):
        holder.succeed("rm /var/lib/unhealthy && systemctl restart trust-rollout")
        wait_deployed(other, "sick")
        other.succeed("rm /var/lib/unhealthy")
        lock_is("free")

    with subtest("a failed switch keeps the lock until a deployer clears it"):
        commit("broken")
        for n in (node1, node2):
            pending_or_failed = (
                "journalctl -u trust-rollout | grep -qF 'the rollout lock stays held: deployment failed'"
                " || comin confirmation show | grep -q 'needed for deploying'"
            )
            n.wait_until_succeeds(pending_or_failed, timeout=240)
        node1.wait_until_succeeds("! trust-rollout status | grep -qx free", timeout=240)
        holder = node1 if node1.succeed("trust-rollout status").strip() == "node1" else node2
        other = node2 if holder is node1 else node1
        holder.wait_until_succeeds(
            "journalctl -u trust-rollout | grep -qF 'stays held: deployment failed'", timeout=240
        )
        pending(other)
        holder.succeed("systemctl restart trust-rollout")
        holder.sleep(15)
        lock_is(holder.name)
        pending(other)

        # The fix is merged. The deployer clears the lock only when the nodes have
        # it: a node still waiting with the broken one would be confirmed for it.
        fix = commit("v3")
        for n in (node1, node2):
            n.wait_until_succeeds(
                f"journalctl -u comin | grep -qF 'available for deployment with commit {fix}'",
                timeout=240,
            )
        node1.succeed("trust-rollout unlock")
        for n in (node1, node2):
            wait_deployed(n, "v3")
        lock_is("free")

    def evaluated(node, commit_id):
        node.wait_until_succeeds(
            f"journalctl -u comin | grep -qF 'available for deployment with commit {commit_id}'",
            timeout=240,
        )

    with subtest("a reverted commit that was never deployed is not confirmed"):
        node1.succeed("trust-rollout lock alice")
        commit("broken-again")
        for n in (node1, node2):
            pending(n)
        # the closure is the deployed one again, which `comin` does not submit
        revert = commit("v3")
        for n in (node1, node2):
            n.wait_until_succeeds(
                f"journalctl -u comin | grep -qF '{revert}'", timeout=240
            )
        node1.sleep(30)
        node1.succeed("trust-rollout unlock")
        node1.sleep(20)
        for n in (node1, node2):
            assert deployed(n, "v3")
        lock_is("free")

    def now(node):
        return node.succeed("date '+%Y-%m-%d %H:%M:%S'").strip()

    def alerted(node, since, message):
        node.wait_until_succeeds(
            f"journalctl -u trust-rollout-report -p err --since '{since}' | grep -qF '{message}'",
            timeout=180,
        )

    def current(commit_id):
        for name in ("node1", "node2"):
            node1.wait_until_succeeds(
                f"trust-rollout revisions | grep -q '^{name} current commit={commit_id} '",
                timeout=180,
            )

    head = lambda: forge.succeed(f"{REPO} rev-parse HEAD").strip()

    def quiet():
        """No alert for longer than the staleness threshold."""
        since = {n: now(n) for n in (node1, node2)}
        node1.sleep(50)
        for n, at in since.items():
            n.fail(f"journalctl -u trust-rollout-report -p err --since '{at}' | grep -q ALERT")

    with subtest("nodes at the head of main report it and do not alert"):
        current(head())
        quiet()

    with subtest("a commit that changes no closure is reached without deploying"):
        forge.succeed(f"{REPO} commit -q --allow-empty -m nothing && {REPO} push -q /home/git/site.git HEAD:main")
        current(head())
        quiet()

    with subtest("a node running something else alerts"):
        since = now(node1)
        running = node1.succeed("readlink /var/lib/current").strip()
        node1.succeed("ln -sfn /nix/store/pushed-by-hand /var/lib/current")
        alerted(node1, since, "ALERT: behind main")
        node1.succeed(f"ln -sfn {running} /var/lib/current")
        current(head())

    with subtest("a commit that is refused makes the nodes alert"):
        since = {n: now(n) for n in (node1, node2)}
        forge.succeed(
            f"{REPO} -c commit.gpgsign=false commit -q --allow-empty -m unsigned"
            f" && {REPO} push -q /home/git/site.git HEAD:main"
        )
        for n, at in since.items():
            alerted(n, at, "ALERT: behind main")
        commit("v4")
        for n in (node1, node2):
            wait_deployed(n, "v4")
        current(head())

    with subtest("an unreachable forge makes a node alert"):
        since = now(node1)
        forge.succeed("systemctl stop sshd.service")
        alerted(node1, since, "ALERT: behind main")
        forge.succeed("systemctl start sshd.service")
        current(head())

    with subtest("a node that stops reporting is noticed by its peers"):
        since = now(node1)
        node2.crash()
        alerted(node1, since, "ALERT: no report from node2 for")

    with subtest("a peer that has never reported is noticed"):
        since = now(node1)
        node1.succeed("trust-rollout forget node2")
        alerted(node1, since, "ALERT: no report from node2 at all")
  '';
}
