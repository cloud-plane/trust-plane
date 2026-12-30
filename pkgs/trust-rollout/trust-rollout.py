# SPDX-License-Identifier: Apache-2.0
"""Rollout gate of pull deployment (design 7.5).

`comin` waits for a confirmation before it switches. `run` gives it while
holding a lock in etcd, so that one node deploys at a time, and keeps the lock
when the node or the cluster is not healthy afterwards.
"""

import argparse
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


class Failed(Exception):
    """A deployment or the check after it failed: the lock stays held."""


class Lock:
    """One etcd key, whose value names the holder. It has no lease: it outlives
    this process and the node's reboot."""

    def __init__(self, etcdctl, key):
        self.etcdctl = etcdctl
        self.key = key

    def _run(self, args, stdin=None):
        return subprocess.run(
            self.etcdctl + args,
            input=stdin,
            capture_output=True,
            check=True,
            text=True,
            timeout=30,
        ).stdout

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


def manual(holder):
    """The lock value of a hold taken by hand, which no gate takes for its own,
    even under a node's name."""
    return f"manual:{holder}"


def state_dir():
    return os.environ.get("STATE_DIRECTORY", "/var/lib/trust-rollout")


def alert(message):
    # `<3>` is the journal's priority `err`, which is what gets paged
    print(f"<3>ALERT: {message}", file=sys.stderr, flush=True)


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
    args = parser.parse_args()

    with open(args.config, encoding="utf-8") as file:
        config = json.load(file)
    etcdctl = ["etcdctl", f"--endpoints={','.join(config['endpoints'])}"]
    for flag, key in (("cacert", "caFile"), ("cert", "certFile"), ("key", "keyFile")):
        if config[key]:
            etcdctl.append(f"--{flag}={config[key]}")
    lock = Lock(etcdctl, config["lockKey"])

    if args.command == "status":
        print(lock.holder() or "free")
    elif args.command == "lock":
        if not lock.acquire(manual(args.holder)):
            sys.exit(f"held by {lock.holder()}")
    elif args.command == "unlock":
        lock.clear()
    else:
        logging.basicConfig(format="%(levelname)s %(message)s", level=logging.INFO)
        args.node = config["node"]
        args.health_command = config["healthCommand"]
        args.health_timeout = config["healthTimeoutSeconds"]
        args.deploy_timeout = config["deployTimeoutSeconds"]
        args.interval = 2
        args.backoff = 30
        args.state_dir = state_dir()
        channel = grpc.insecure_channel("unix:///run/comin-grpc.sock")
        Gate(lock, services_pb2_grpc.CominStub(channel), args).run()


if __name__ == "__main__":
    main()
