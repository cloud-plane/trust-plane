# SPDX-License-Identifier: Apache-2.0
"""Rollout gate of pull deployment (design 7.5).

`comin` waits for a confirmation before it switches. `run` gives it while
holding a lock in etcd, so that one node deploys at a time, and keeps the lock
when the node or the cluster is not healthy afterwards.

`report`, run by a timer, publishes to etcd what this node has evaluated and
runs, and alerts when it stays behind the head of `main`, or when another node
stops reporting.
"""

import argparse
import base64
import contextlib
import json
import logging
import os
import subprocess
import sys
import time

import grpc
import services_pb2
import services_pb2_grpc
from google.protobuf import empty_pb2

log = logging.getLogger("trust-rollout")

# time after a boot for `comin` to fetch and evaluate before anything is alerted
BOOT_GRACE_SECONDS = 600


class Failed(Exception):
    """A deployment or the check after it failed: the lock stays held."""


class Lock:
    """One etcd key, whose value names the holder. It has no lease: it outlives
    this process and the node's reboot."""

    def __init__(self, etcdctl, key):
        self.etcdctl = etcdctl
        self.key = key

    def _run(self, args, stdin=None):
        return run_etcdctl(self.etcdctl, args, stdin)

    def _txn(self, compare, request):
        out = self._run(["txn", "-w", "json"], f"{compare}\n\n{request}\n\n\n")
        return json.loads(out).get("succeeded", False)

    def holder(self):
        return self._run(["get", "--print-value-only", self.key]).strip() or None

    def acquire(self, name):
        return self._txn(f'create("{self.key}") = "0"', f"put {self.key} {name}")

    def release(self, name):
        return self._txn(f'value("{self.key}") = "{name}"', f"del {self.key}")

    def clear(self):
        self._run(["del", self.key])


def revisions(state, running_system):
    """What `comin` has fetched and evaluated, and what the node runs."""
    report = {
        "head": "",
        "commit": "",
        "closure": "",
        "running": os.path.realpath(running_system),
        "fetched": False,
    }
    for remote in state.fetcher.git_repository_status.remotes[:1]:
        report["head"] = remote.main.commit_id
        report["fetched"] = bool(
            remote.fetched.value
            and not remote.fetch_error_msg
            and not remote.main.error_msg
        )
    evaluated = [
        g
        for g in [*state.store.generations, state.builder.generation]
        if g.eval_status == "evaluated"
    ]
    if evaluated:
        newest = max(evaluated, key=lambda g: g.eval_ended_at.ToNanoseconds())
        report["commit"] = newest.source.git.selected_commit_id
        report["closure"] = newest.out_path
    return report


def manual(holder):
    """The lock value of a hold taken by hand, which no gate takes for its own,
    even under a node's name."""
    return f"manual:{holder}"


def booted_at():
    return time.time() - time.clock_gettime(time.CLOCK_BOOTTIME)


def boot_id():
    with open("/proc/sys/kernel/random/boot_id", encoding="utf-8") as file:
        return file.read().strip()


def state_dir():
    return os.environ.get("STATE_DIRECTORY", "/var/lib/trust-rollout")


def is_current(report):
    """Whether the node has reached the head of `main`: a commit that leaves
    its closure unchanged is reached by evaluating it, without deploying."""
    return bool(
        report["fetched"]
        and report["head"]
        and report["commit"] == report["head"]
        and report["closure"] == report["running"]
    )


class Reporter:
    def __init__(self, etcdctl, comin, config):
        self.etcdctl = etcdctl
        self.comin = comin
        self.node = config["node"]
        self.peers = config["peers"]
        self.prefix = config["revisionPrefix"]
        self.running_system = config["runningSystem"]
        self.stale_after = config["staleAfterSeconds"]
        self.state_file = os.path.join(state_dir(), "current-at")
        # the first boot that found the node behind, until it is current again
        self.behind_file = os.path.join(state_dir(), "behind-boot")

    def settling(self):
        """Just booted: nothing is up to date yet, here or about the peers."""
        return time.time() - booted_at() < min(BOOT_GRACE_SECONDS, self.stale_after)

    def grace(self, current):
        """Whether being behind may still be a matter of having just booted.
        Only the first boot to find the node behind gets that, or a node that
        reboots often would never alert."""
        if current:
            with contextlib.suppress(FileNotFoundError):
                os.remove(self.behind_file)
            return True
        boot = boot_id()
        try:
            with open(self.behind_file, encoding="utf-8") as file:
                first = file.read()
        except FileNotFoundError:
            first = ""
        if not first:
            with open(self.behind_file, "w", encoding="utf-8") as file:
                file.write(boot)
            first = boot
        return first == boot and self.settling()

    def current_at(self, current):
        """When the node was last at the head of `main`. A node that never was
        counts from its first report."""
        if not current:
            try:
                with open(self.state_file, encoding="utf-8") as file:
                    return float(file.read())
            except (OSError, ValueError):
                pass
        now = time.time()
        with open(self.state_file, "w", encoding="utf-8") as file:
            file.write(str(now))
        return now

    def publish(self):
        try:
            report = revisions(
                self.comin.GetState(empty_pb2.Empty(), timeout=30),
                self.running_system,
            )
        except grpc.RpcError as error:
            log.warning("comin: %s", error.details())
            report = dict.fromkeys(("head", "commit", "closure"), "")
            report["running"] = os.path.realpath(self.running_system)
            report["fetched"] = False
        report["current"] = is_current(report)
        report["current_at"] = self.current_at(report["current"])
        report["time"] = time.time()

        grace = self.grace(report["current"])
        behind = report["time"] - report["current_at"]
        if behind > self.stale_after and not grace:
            alert(
                f"behind main for {int(behind)} s: head={report['head'] or '?'}"
                f" evaluated={report['commit'] or '?'}"
                f" fetched={str(report['fetched']).lower()}"
            )
        if self.etcdctl is not None:
            run_etcdctl(
                self.etcdctl, ["put", self.prefix + self.node], json.dumps(report)
            )

    def reports(self):
        out = run_etcdctl(self.etcdctl, ["get", "--prefix", "-w", "json", self.prefix])
        found = {}
        for kv in json.loads(out).get("kvs", []):
            name = base64.b64decode(kv["key"]).decode().removeprefix(self.prefix)
            found[name] = json.loads(base64.b64decode(kv["value"]))
        return found

    def watch_peers(self):
        if self.etcdctl is None or self.settling():
            return
        reports = self.reports()
        for name, report in reports.items():
            silent = time.time() - report["time"]
            if name != self.node and silent > self.stale_after:
                alert(f"no report from {name} for {int(silent)} s")
        for name in self.peers:
            if name != self.node and name not in reports:
                alert(f"no report from {name} at all")


def alert(message):
    # `<3>` is the journal's priority `err`, which is what gets paged
    print(f"<3>ALERT: {message}", file=sys.stderr, flush=True)


def run_etcdctl(etcdctl, args, stdin=None):
    return subprocess.run(
        etcdctl + args,
        input=stdin,
        capture_output=True,
        check=True,
        text=True,
        timeout=30,
    ).stdout


class Gate:
    def __init__(self, lock, comin, args):
        self.lock = lock
        self.comin = comin
        self.args = args
        self.stuck = ""
        # there while a generation was confirmed under the lock we hold
        self.confirmed = os.path.join(args.state_dir, "confirmed")

    def forget_confirmed(self):
        with contextlib.suppress(FileNotFoundError):
            os.remove(self.confirmed)

    def release(self):
        self.lock.release(self.args.node)
        self.forget_confirmed()

    def state(self):
        return self.comin.GetState(empty_pb2.Empty(), timeout=30)

    def healthy(self):
        try:
            return (
                subprocess.run(
                    [self.args.health_command], check=False, timeout=120
                ).returncode
                == 0
            )
        except subprocess.TimeoutExpired:
            return False

    def check_after(self):
        deadline = time.monotonic() + self.args.health_timeout
        while not self.healthy():
            if time.monotonic() > deadline:
                raise Failed("cluster unhealthy after the deployment")
            time.sleep(self.args.interval)

    @staticmethod
    def stored(state, generation):
        return any(g.uuid == generation for g in state.store.generations)

    def pending(self):
        """The generation waiting for a confirmation. `comin` can go on naming
        one that it has discarded, which it would not deploy."""
        state = self.state()
        generation = state.deploy_confirmer.submitted
        return generation if self.stored(state, generation) else ""

    def wait_for(self, generation):
        """The deployment of a confirmed generation, or None if `comin` had
        replaced or discarded it."""
        deadline = time.monotonic() + self.args.deploy_timeout
        discarded = False
        while time.monotonic() < deadline:
            state = self.state()
            found = [
                d for d in state.store.deployments if d.generation.uuid == generation
            ]
            if found and found[-1].status in ("done", "failed"):
                return found[-1]
            pending = state.deploy_confirmer.submitted
            if not found and pending and pending != generation:
                return None
            if not found and not state.deployer.is_deploying.value:
                # seen twice: a deployment may be about to be recorded
                if discarded and not self.stored(state, generation):
                    return None
                discarded = not self.stored(state, generation)
            time.sleep(self.args.interval)
        raise Failed("deployment did not finish in time")

    def resume(self):
        """Check a deployment that this process did not see to its end."""
        deadline = time.monotonic() + self.args.deploy_timeout
        while (state := self.state()).deployer.is_deploying.value:
            if time.monotonic() > deadline:
                raise Failed("deployment did not finish in time")
            time.sleep(self.args.interval)
        deployments = sorted(
            state.store.deployments, key=lambda d: d.created_at.ToNanoseconds()
        )
        if deployments and deployments[-1].status == "failed":
            raise Failed("deployment failed")
        self.check_after()

    def deploy(self, generation):
        """Confirm one pending generation. The lock is ours. False if the
        cluster is not fit for it."""
        if not self.healthy():
            log.warning("cluster unhealthy, not deploying")
            return False
        with open(self.confirmed, "w", encoding="utf-8") as file:
            file.write(generation)
        # by identifier: a generation that replaced this one is not accepted
        self.comin.Confirm(
            services_pb2.ConfirmRequest(generationUuid=generation, **{"for": "deploy"}),
            timeout=30,
        )
        log.info("confirmed generation %s", generation)
        deployment = self.wait_for(generation)
        if deployment is None:
            return True
        if deployment.status == "failed":
            raise Failed("deployment failed")
        self.check_after()
        log.info("generation %s deployed", generation)
        return True

    def step(self):
        """One pass of the loop. Returns how long to wait before the next."""
        try:
            holder = self.lock.holder()
            if holder != self.args.node:
                self.stuck = ""
                pending = self.pending()
                if holder is None and pending and self.lock.acquire(self.args.node):
                    self.forget_confirmed()
                    deployed = self.deploy(pending)
                    self.release()
                    if not deployed:
                        return self.args.backoff
            elif self.stuck:
                alert(f"the rollout lock stays held: {self.stuck}")
                return self.args.backoff
            else:
                # the lock is ours already: this process or the node restarted
                if os.path.exists(self.confirmed):
                    self.resume()
                self.release()
        except Failed as error:
            self.stuck = str(error)
            alert(f"the rollout lock stays held: {error}")
        except (grpc.RpcError, subprocess.SubprocessError) as error:
            # comin or etcd away: the lock, if ours, is picked up again
            log.warning("%s", getattr(error, "stderr", None) or error)
        return self.args.interval

    def run(self):
        while True:
            time.sleep(self.step())


def main():
    parser = argparse.ArgumentParser(prog="trust-rollout")
    parser.add_argument("--config", required=True, help=argparse.SUPPRESS)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("run", help="confirm pending deployments (the service)")
    commands.add_parser("status", help="print the lock holder, or `free`")
    lock_parser = commands.add_parser("lock", help="hold the lock, e.g. during a push")
    lock_parser.add_argument("holder")
    commands.add_parser("unlock", help="clear the lock, whoever holds it")
    commands.add_parser("report", help="publish this node's revisions (the timer)")
    commands.add_parser("revisions", help="print what every node has and runs")
    forget = commands.add_parser("forget", help="drop a removed node's report")
    forget.add_argument("node")
    args = parser.parse_args()

    with open(args.config, encoding="utf-8") as file:
        config = json.load(file)
    etcdctl = None
    if config["endpoints"]:
        etcdctl = ["etcdctl", f"--endpoints={','.join(config['endpoints'])}"]
        for flag, key in (
            ("cacert", "caFile"),
            ("cert", "certFile"),
            ("key", "keyFile"),
        ):
            if config[key]:
                etcdctl.append(f"--{flag}={config[key]}")
    elif args.command != "report":
        sys.exit("no etcd is configured (trust.pull.rollout.etcd.endpoints)")
    lock = Lock(etcdctl, config["lockKey"])
    logging.basicConfig(format="%(levelname)s %(message)s", level=logging.INFO)
    channel = grpc.insecure_channel("unix:///run/comin-grpc.sock")
    comin = services_pb2_grpc.CominStub(channel)
    reporter = Reporter(etcdctl, comin, config)

    if args.command == "status":
        print(lock.holder() or "free")
    elif args.command == "lock":
        if not lock.acquire(manual(args.holder)):
            sys.exit(f"held by {lock.holder()}")
    elif args.command == "unlock":
        lock.clear()
    elif args.command == "report":
        try:
            reporter.publish()
            reporter.watch_peers()
        except subprocess.SubprocessError as error:
            # the node's own staleness is judged without etcd
            log.warning("%s", getattr(error, "stderr", None) or error)
    elif args.command == "revisions":
        for name, report in sorted(reporter.reports().items()):
            print(
                name,
                "current" if report["current"] else "behind",
                f"commit={report['commit']} head={report['head']}",
                f"closure={report['closure']} running={report['running']}",
                f"reported={int(time.time() - report['time'])}s-ago",
            )
    elif args.command == "forget":
        run_etcdctl(etcdctl, ["del", reporter.prefix + args.node])
    else:
        args.node = config["node"]
        args.health_command = config["healthCommand"]
        args.health_timeout = config["healthTimeoutSeconds"]
        args.deploy_timeout = config["deployTimeoutSeconds"]
        args.interval = 2
        args.backoff = 30
        args.state_dir = state_dir()
        Gate(lock, comin, args).run()


if __name__ == "__main__":
    main()
