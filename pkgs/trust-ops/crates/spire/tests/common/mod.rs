// SPDX-License-Identifier: Apache-2.0
//! A real `spire-server` and a real site repository for the tests.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

use tempfile::TempDir;
use trust_ops_spire::{Config, Source};

/// A port for the server's TCP API, which the tests do not use but SPIRE
/// insists on: 0 means its default, which parallel tests would share.
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

pub struct Server {
    pub binary: PathBuf,
    pub dir: TempDir,
    child: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    pub fn start(binary: PathBuf) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name).display().to_string();
        let config = format!(
            r#"server {{
  bind_address = "127.0.0.1"
  bind_port = "{}"
  socket_path = "{}"
  trust_domain = "site-a.test"
  data_dir = "{}"
}}
plugins {{
  DataStore "sql" {{ plugin_data {{ database_type = "sqlite3" connection_string = "{}" }} }}
  KeyManager "memory" {{ plugin_data {{}} }}
  NodeAttestor "join_token" {{ plugin_data {{}} }}
}}"#,
            free_port(),
            at("api.sock"),
            at("data"),
            at("db.sqlite")
        );
        fs::write(dir.path().join("server.conf"), config).unwrap();
        let child = Command::new(&binary)
            .args(["run", "-config"])
            .arg(dir.path().join("server.conf"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let server = Self { binary, dir, child };
        for _ in 0..100 {
            if server.command(&["healthcheck"]).status.success() {
                return server;
            }
            sleep(Duration::from_millis(200));
        }
        panic!("spire-server did not come up");
    }

    pub fn command(&self, args: &[&str]) -> std::process::Output {
        Command::new(&self.binary)
            .args(args)
            .arg("-socketPath")
            .arg(self.dir.path().join("api.sock"))
            .output()
            .unwrap()
    }

    pub fn run(&self, args: &[&str]) -> Vec<u8> {
        let out = self.command(args);
        assert!(out.status.success(), "{args:?}: {out:?}");
        out.stdout
    }

    pub fn file(&self, name: &str, content: &[u8]) -> String {
        let path = self.dir.path().join(name);
        fs::write(&path, content).unwrap();
        path.display().to_string()
    }

    /// Writes with `entry create` or `update` and checks every status.
    pub fn write(&self, verb: &str, data: &str) {
        let data = self.file("data.json", data.as_bytes());
        let out = self.run(&["entry", verb, "-data", &data, "-output", "json"]);
        let out: serde_json::Value = serde_json::from_slice(&out).unwrap();
        for result in out["results"].as_array().unwrap() {
            assert_eq!(result["status"]["code"], 0, "{result}");
        }
    }
}

/// The server named by the package check, if any.
pub fn server() -> Option<Server> {
    let binary = std::env::var_os("TRUST_OPS_SPIRE_SERVER");
    if binary.is_none() {
        eprintln!("skipped: TRUST_OPS_SPIRE_SERVER is not set");
    }
    binary.map(|b| Server::start(Path::new(&b).to_owned()))
}

pub fn run(dir: &Path, program: &str, args: &[&str]) -> String {
    let out = Command::new(program)
        .args(args)
        .current_dir(dir)
        .env("GNUPGHOME", dir.join("gnupg"))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "{program} {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// A site repository with an SSH signer and a stranger.
pub struct Site {
    pub dir: TempDir,
}

impl Site {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for name in ["signer", "stranger"] {
            run(
                dir.path(),
                "ssh-keygen",
                &["-q", "-t", "ed25519", "-N", "", "-f", name],
            );
        }
        fs::create_dir(dir.path().join("repo")).unwrap();
        let site = Self { dir };
        site.git(&["init", "-q", "-b", "main"]);
        site
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn git(&self, args: &[&str]) -> String {
        let repo = self.path("repo").display().to_string();
        let mut all = vec![
            "-C",
            &repo,
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.org",
        ];
        all.extend(args);
        run(self.dir.path(), "git", &all)
    }

    pub fn commit_with(&self, content: &str, sign: &[String]) -> String {
        fs::write(self.path("repo/file"), content).unwrap();
        self.git(&["add", "file"]);
        let mut args: Vec<&str> = sign.iter().map(String::as_str).collect();
        args.extend(["commit", "-q", "--allow-empty", "-m", content]);
        self.git(&args);
        self.git(&["rev-parse", "HEAD"])
    }

    /// A commit signed with the SSH key `name`.
    pub fn commit(&self, content: &str, name: &str) -> String {
        let key = format!("user.signingkey={}", self.path(name).display());
        let sign = [
            "-c",
            "gpg.format=ssh",
            "-c",
            &key,
            "-c",
            "commit.gpgsign=true",
        ];
        self.commit_with(content, &sign.map(String::from))
    }

    /// The source of a node that lists `signer` and `gpg_keys`.
    pub fn source(&self, gpg_keys: &[PathBuf]) -> Source {
        let public = fs::read_to_string(self.path("signer.pub")).unwrap();
        Source::open(Config {
            url: self.path("repo").display().to_string(),
            branch: "main".into(),
            state_dir: self.path("state"),
            ssh_keys: vec![public.trim().to_owned()],
            gpg_key_files: gpg_keys.to_vec(),
        })
        .unwrap()
    }
}
