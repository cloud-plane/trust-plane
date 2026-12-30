# SPDX-License-Identifier: Apache-2.0
"""Unit tests of `trust-rollout`, run by its package build: the states of
`comin` and of the lock that a VM test cannot time. The real `comin` and etcd
are exercised by the `rollout` VM test."""

import contextlib
import importlib.util
import io
import os
import tempfile
import types
import unittest
from unittest import mock

import services_pb2

spec = importlib.util.spec_from_file_location("rollout", os.environ["TRUST_ROLLOUT"])
rollout = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rollout)


class Lock:
    def __init__(self, value=None):
        self.value = value
        self.release_fails = False

    def holder(self):
        return self.value

    def acquire(self, name):
        if self.value is not None:
            return False
        self.value = name
        return True

    def release(self, name):
        if self.release_fails:
            raise rollout.subprocess.SubprocessError("etcd away")
        if self.value == name:
            self.value = None


class Comin:
    """A `comin` whose state the test sets; confirming a pending generation it
    still stores deploys it at once."""

    def __init__(self, pending="", stored=None):
        self.value = services_pb2.State()
        self.value.deploy_confirmer.submitted = pending
        for uuid in [pending] if stored is None else stored:
            if uuid:
                self.value.store.generations.add(uuid=uuid)
        self.confirmed = []
        self.status = "done"

    def GetState(self, _request, timeout):
        return self.value

    def Confirm(self, request, timeout):
        self.confirmed.append(request.generationUuid)
        self.value.deploy_confirmer.submitted = ""
        if request.generationUuid in [g.uuid for g in self.value.store.generations]:
            deployment = self.value.store.deployments.add(status=self.status)
            deployment.generation.uuid = request.generationUuid


class GateTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state_dir = directory.name
        self.healthy = True

    def gate(self, lock, comin):
        args = types.SimpleNamespace(
            node="node1",
            health_command="true",
            health_timeout=0,
            deploy_timeout=0.2,
            interval=0.01,
            backoff=30,
            state_dir=self.state_dir,
        )
        gate = rollout.Gate(lock, comin, args)
        gate.healthy = lambda: self.healthy
        return gate

    def step(self, gate):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            delay = gate.step()
        return delay, errors.getvalue()

    def test_deploys_a_pending_generation_and_frees_the_lock(self):
        lock, comin = Lock(), Comin("a")
        self.step(self.gate(lock, comin))
        self.assertEqual(comin.confirmed, ["a"])
        self.assertIsNone(lock.value)

    def test_a_discarded_generation_is_left_alone(self):
        lock, comin = Lock(), Comin("a", stored=["b"])
        self.step(self.gate(lock, comin))
        self.assertEqual(comin.confirmed, [])
        self.assertIsNone(lock.value)

    def test_a_generation_discarded_while_confirmed_frees_the_lock(self):
        lock, comin = Lock(), Comin("a")
        confirm = comin.Confirm

        def discard_first(request, timeout):
            del comin.value.store.generations[:]
            confirm(request, timeout)

        comin.Confirm = discard_first
        gate = self.gate(lock, comin)
        gate.args.deploy_timeout = 5
        self.step(gate)
        self.assertIsNone(lock.value)

    def test_a_failed_deployment_keeps_the_lock_and_alerts(self):
        lock, comin = Lock(), Comin("a")
        comin.status = "failed"
        gate = self.gate(lock, comin)
        _, errors = self.step(gate)
        self.assertEqual(lock.value, "node1")
        self.assertIn("<3>ALERT: the rollout lock stays held", errors)
        _, errors = self.step(gate)
        self.assertIn("<3>ALERT: the rollout lock stays held", errors)

    def test_an_unhealthy_cluster_is_retried_after_a_while(self):
        lock, comin = Lock(), Comin("a")
        self.healthy = False
        delay, _ = self.step(self.gate(lock, comin))
        self.assertEqual((comin.confirmed, lock.value), ([], None))
        self.assertEqual(delay, 30)

    def test_a_lock_taken_without_confirming_is_given_back(self):
        lock, comin = Lock(), Comin("a")
        self.healthy = False
        lock.release_fails = True
        self.step(self.gate(lock, comin))
        self.assertEqual(lock.value, "node1")
        lock.release_fails = False
        # a restarted gate, the cluster still unhealthy
        self.step(self.gate(lock, comin))
        self.assertIsNone(lock.value)

    def test_a_restart_after_confirming_checks_before_releasing(self):
        lock, comin = Lock(), Comin("a")
        comin.status = "failed"
        self.step(self.gate(lock, comin))
        self.step(self.gate(lock, comin))
        self.assertEqual(lock.value, "node1")

    def test_a_manual_hold_under_a_node_name_is_not_the_nodes(self):
        lock, comin = Lock(), Comin()
        lock.acquire(rollout.manual("node1"))
        self.step(self.gate(lock, comin))
        self.assertEqual(lock.value, rollout.manual("node1"))
        self.assertNotEqual(lock.value, "node1")


class ReporterTest(unittest.TestCase):
    def report(self, booted, last_current=0.0, peer_time=None):
        """The alerts of a report at time 10000 of a node that is behind."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        with open(os.path.join(directory.name, "current-at"), "w") as file:
            file.write(str(last_current))
        config = {
            "node": "node1",
            "revisionPrefix": "/r/",
            "runningSystem": "/nowhere",
            "staleAfterSeconds": 3600,
        }
        with mock.patch.dict(os.environ, {"STATE_DIRECTORY": directory.name}):
            reporter = rollout.Reporter([], Comin(), config)
        reporter.reports = lambda: (
            {} if peer_time is None else {"node2": {"time": peer_time}}
        )
        errors = io.StringIO()
        with (
            mock.patch.object(rollout.time, "time", return_value=10000.0),
            mock.patch.object(rollout, "booted_at", return_value=booted),
            mock.patch.object(rollout, "run_etcdctl"),
            contextlib.redirect_stderr(errors),
        ):
            reporter.publish()
            reporter.watch_peers()
        return errors.getvalue()

    def test_a_node_long_behind_alerts(self):
        self.assertIn("behind main", self.report(booted=0.0))

    def test_time_powered_off_is_not_time_behind(self):
        self.assertEqual(self.report(booted=9900.0), "")

    def test_a_peer_is_not_silent_just_because_this_node_was_off(self):
        self.assertEqual(self.report(booted=9900.0, peer_time=0.0), "")
        self.assertIn("no report from node2", self.report(booted=0.0, peer_time=0.0))


if __name__ == "__main__":
    unittest.main()
