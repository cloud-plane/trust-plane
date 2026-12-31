# SPDX-License-Identifier: Apache-2.0
#
# `trust.pull` (design 7.5): a node follows the `main` of its site repository.
# `forge` stands for the site's forge (git over SSH), its CI and its binary
# cache; `node` runs the module with the real `comin`, nix and git.
#  - a signed commit is evaluated, substituted from the signed cache (nothing is
#    built) and waits; only root can confirm it
#  - a commit that is unsigned, or signed by another key, is not evaluated
#  - a `main` that no longer contains the last deployed commit is refused
#  - a closure that is not in the cache fails instead of being built
#  - a testing branch is ignored
#  - without the rollout gate, a node that stays behind `main` alerts
#  - `merged` fetches over `https://` with a token and takes a merge commit
#    signed with GPG, as a forge signs its merges; the merged commits are not
#    signed themselves
#
# The builder ends with `:` so that bash, not coreutils, is its last process:
# `chmod` closes stderr before it exits, and nix then kills the builder.
#
# The site flake has no inputs: its "system" is a derivation with a
# `switch-to-configuration` that records its version, so no nixpkgs is
# evaluated in the VM. It is marked `allowSubstitutes = false`, as NixOS marks
# the real system closure.
{ self, pkgs, ... }:
let
  forge = import ./lib/pull-forge.nix { inherit pkgs; };
  inherit (forge) snakeoil cacheSecretKey cachePublicKey;

  # Throwaway keys and a certificate for the forge. Never use them outside tests.
  token = "trust-pull-test-token";
  keys =
    pkgs.runCommand "pull-test-keys"
      {
        nativeBuildInputs = [
          pkgs.gnupg
          pkgs.openssl
        ];
      }
      ''
        mkdir $out
        export GNUPGHOME=$(mktemp -d)
        for name in forge stranger; do
          gpg --batch --pinentry-mode loopback --passphrase "" \
            --quick-generate-key "$name@example.org" ed25519 sign never
          gpg --armor --export "$name@example.org" > $out/$name.pub
          gpg --armor --batch --pinentry-mode loopback --passphrase "" \
            --export-secret-keys "$name@example.org" > $out/$name.key
        done
        gpgconf --kill all
        openssl req -x509 -newkey ed25519 -nodes -days 36500 -subj /CN=forge \
          -addext subjectAltName=DNS:forge -addext basicConstraints=critical,CA:FALSE \
          -keyout $out/tls.key -out $out/tls.crt
      '';

  siteFlake = pkgs.writeText "flake.nix" ''
    {
      outputs = _:
      let
        # a store path the flake did not build, as a build input
        input = path: builtins.appendContext path { "''${path}" = { path = true; }; };
        bash = input "${pkgs.bash}";
        coreutils = input "${pkgs.coreutils}";
      in
      {
        nixosConfigurations.node.config = {
          services.comin.machineId = null;
          system.build.toplevel = derivation {
            name = "site-system-@VERSION@";
            system = "${pkgs.stdenv.hostPlatform.system}";
            allowSubstitutes = false;
            builder = "''${bash}/bin/bash";
            args = [
              "-c"
              "PATH=''${coreutils}/bin; mkdir -p $out/bin; printf '#!''${bash}/bin/bash\\necho @VERSION@ > /var/lib/deployed\\n' > $out/bin/switch-to-configuration; chmod +x $out/bin/switch-to-configuration; :"
            ];
          };
        };
      };
    }
  '';
in
pkgs.testers.runNixOSTest {
  name = "trust-pull";

  nodes.forge =
    { config, pkgs, ... }:
    {
      imports = [ forge.module ];
      # git over HTTPS behind a token, beside the cache
      services.fcgiwrap.instances.git = {
        process.user = "git";
        process.group = "users";
        socket = { inherit (config.services.nginx) user group; };
      };
      services.nginx.virtualHosts.forge = {
        addSSL = true;
        sslCertificate = "${keys}/tls.crt";
        sslCertificateKey = "${keys}/tls.key";
        locations."~ ^/git(/.*)$".extraConfig = ''
          auth_basic forge;
          auth_basic_user_file ${pkgs.writeText "htpasswd" "x-access-token:{PLAIN}${token}\n"};
          include ${config.services.nginx.package}/conf/fastcgi_params;
          fastcgi_param SCRIPT_FILENAME ${pkgs.git}/libexec/git-core/git-http-backend;
          fastcgi_param GIT_PROJECT_ROOT /home/git;
          fastcgi_param GIT_HTTP_EXPORT_ALL 1;
          fastcgi_param PATH_INFO $1;
          fastcgi_param REMOTE_USER $remote_user;
          fastcgi_pass unix:${config.services.fcgiwrap.instances.git.socket.address};
        '';
      };
      networking.firewall.allowedTCPPorts = [ 443 ];
      environment.systemPackages = [ pkgs.gnupg ];
    };

  nodes.merged = {
    imports = [ self.nixosModules.pull ];
    virtualisation.writableStore = true;
    virtualisation.memorySize = 2048;
    security.pki.certificateFiles = [ "${keys}/tls.crt" ];
    trust.pull = {
      enable = true;
      url = "https://forge/git/merged.git";
      tokenFile = "/var/lib/pull/token";
      signers.gpgKeyFiles = [ "${keys}/forge.pub" ];
      cache = {
        url = "http://forge";
        publicKey = cachePublicKey;
      };
      pollSeconds = 5;
    };
    services.comin.hostname = "node";
  };

  nodes.node = {
    imports = [ self.nixosModules.pull ];
    virtualisation.writableStore = true;
    virtualisation.memorySize = 2048;
    users.users.alice.isNormalUser = true;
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
        reportSeconds = 5;
        staleAfterSeconds = 30;
      };
    };
    # The refusal of a rewritten `main` is only logged at debug level.
    services.comin.debug = true;
  };

  testScript = ''
    REPO = "git -C /root/site"
    deployed = "cat /var/lib/deployed"

    def commit(version, key="/root/signer", branch="main", cached=True):
        forge.succeed(f"sed 's/@VERSION@/{version}/g' ${siteFlake} > /root/site/flake.nix")
        sign = f"-c gpg.format=ssh -c user.signingkey={key} -c commit.gpgsign=true" if key else ""
        forge.succeed(f"{REPO} add flake.nix")
        forge.succeed(f"{REPO} {sign} commit -q -m {version}")
        # the site's CI publishes before the merge reaches the nodes
        if cached:
            forge.succeed(
                "cd /root/site && out=$(nix build --no-link --print-out-paths "
                "'.#nixosConfigurations.node.config.system.build.toplevel') && "
                "nix copy --to 'file:///srv/cache?secret-key=/root/cache.key' $out"
            )
        forge.succeed(f"{REPO} push -q --force /home/git/site.git HEAD:{branch}")
        return forge.succeed(f"{REPO} rev-parse HEAD").strip()

    def seen(message):
        node.wait_until_succeeds(f"journalctl -u comin | grep -qF '{message}'", timeout=120)

    def confirm():
        node.wait_until_succeeds(
            "comin confirmation show | grep -q 'needed for deploying'", timeout=180
        )
        node.succeed("comin confirmation accept")

    start_all()
    forge.wait_for_unit("sshd.service")
    forge.wait_for_unit("nginx.service")
    node.wait_for_unit("comin.service")

    with subtest("site: repository, signer and cache"):
        forge.succeed(
            "install -m 0600 ${snakeoil.snakeOilEd25519PrivateKey} /root/signer",
            "ssh-keygen -q -t ed25519 -N \"\" -f /root/stranger",
            "echo '${cacheSecretKey}' > /root/cache.key",
            "git config --global user.name ci && git config --global user.email ci@forge",
            "git config --global safe.directory '*'",
            "git init -q --bare -b main /home/git/site.git && chown -R git: /home/git/site.git",
            "git init -q -b main /root/site",
            "mkdir -p /srv/cache",
        )
        node.succeed(
            "install -d -m 0700 /var/lib/pull",
            "install -m 0600 ${snakeoil.snakeOilEd25519PrivateKey} /var/lib/pull/key",
            "ssh-keyscan -t ed25519 forge > /var/lib/pull/known_hosts",
        )

    with subtest("a signed commit is substituted and waits for root"):
        commit("v1")
        node.wait_until_succeeds(
            "comin confirmation show | grep -q 'needed for deploying'", timeout=180
        )
        node.fail("test -e /var/lib/deployed")
        node.fail("su alice -c 'comin confirmation accept'")
        node.fail("test -e /var/lib/deployed")
        confirm()
        node.wait_until_succeeds(f"{deployed} | grep -qx v1", timeout=60)

    with subtest("an unsigned commit is refused"):
        bad = commit("unsigned", key=None)
        seen(f"the commit {bad} is not evaluated because it is not signed")

    with subtest("a commit signed by another key is refused"):
        bad = commit("stranger", key="/root/stranger")
        seen(f"the commit {bad} is not evaluated because it is not signed")

    with subtest("the next signed commit is taken"):
        v2 = commit("v2")
        confirm()
        node.wait_until_succeeds(f"{deployed} | grep -qx v2", timeout=60)

    with subtest("a testing branch is ignored"):
        testing = commit("testing", branch="testing-node")
        forge.succeed(f"{REPO} reset -q --hard HEAD~1")
        node.sleep(20)
        node.fail(f"journalctl -u comin | grep -qF 'evaluating for commit {testing}'")
        node.succeed(f"{deployed} | grep -qx v2")

    with subtest("a rewritten main is refused"):
        forge.succeed(f"{REPO} reset -q --hard HEAD~1")
        rewritten = commit("rewritten")
        seen("this branch has been hard reset")
        node.fail(f"journalctl -u comin | grep -qF 'evaluating for commit {rewritten}'")
        node.succeed(f"{deployed} | grep -qx v2")

    with subtest("a closure missing from the cache is not built"):
        forge.succeed(f"{REPO} reset -q --hard {v2}")
        missing = commit("uncached", cached=False)
        seen(f"evaluating for commit {missing}")
        node.wait_until_succeeds("journalctl -u comin | grep -qiF 'max-jobs'", timeout=180)
        node.succeed(f"{deployed} | grep -qx v2")

    with subtest("without the gate, a node that stays behind main alerts"):
        node.wait_until_succeeds(
            "journalctl -u trust-rollout-report -p err | grep -qF 'ALERT: behind main'",
            timeout=180,
        )
        node.fail("trust-rollout status")

    MERGED = "git -C /root/merged"

    def merge(version, key="forge"):
        """An unsigned commit on a branch, merged with a signature."""
        forge.succeed(f"{MERGED} switch -q -c topic-{version}")
        forge.succeed(f"sed 's/@VERSION@/{version}/g' ${siteFlake} > /root/merged/flake.nix")
        forge.succeed(f"{MERGED} add flake.nix && {MERGED} commit -q -m {version}")
        forge.succeed(f"{MERGED} switch -q main")
        forge.succeed(
            f"{MERGED} -c user.signingkey={key}@example.org -c gpg.format=openpgp"
            f" merge -q --no-ff -S -m merge-{version} topic-{version}"
        )
        forge.succeed(
            "cd /root/merged && out=$(nix build --no-link --print-out-paths "
            "'.#nixosConfigurations.node.config.system.build.toplevel') && "
            "nix copy --to 'file:///srv/cache?secret-key=/root/cache.key' $out"
        )
        forge.succeed(f"{MERGED} push -q /home/git/merged.git HEAD:main")
        return forge.succeed(f"{MERGED} rev-parse HEAD").strip()

    with subtest("over https, a merge signed by the forge is taken"):
        forge.succeed(
            "gpg --batch --import ${keys}/forge.key ${keys}/stranger.key",
            "git init -q --bare -b main /home/git/merged.git && chown -R git: /home/git/merged.git",
            "git init -q -b main /root/merged",
            f"{MERGED} commit -q --allow-empty -m start",
        )
        merged.succeed(
            "install -d -m 0700 /var/lib/pull",
            "install -m 0600 /dev/null /var/lib/pull/token",
            "echo ${token} > /var/lib/pull/token",
        )
        merge("m1")
        merged.wait_until_succeeds(
            "comin confirmation show | grep -q 'needed for deploying'", timeout=180
        )
        merged.succeed("comin confirmation accept")
        merged.wait_until_succeeds("grep -qx m1 /var/lib/deployed", timeout=60)

    with subtest("over https, a merge signed by another key is refused"):
        bad = merge("m2", key="stranger")
        merged.wait_until_succeeds(
            f"journalctl -u comin | grep -qF 'the commit {bad} is not evaluated because it is not signed'",
            timeout=120,
        )
        merged.succeed("grep -qx m1 /var/lib/deployed")
  '';
}
