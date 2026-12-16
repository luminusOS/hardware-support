import re
import sys
import unittest
import uuid
from collections import deque
from dataclasses import replace
from pathlib import Path
from types import ModuleType, SimpleNamespace

import _sources
import owner
import projection
import revoke_adapter
import session_units
from collector import Identity as Account
from coordinator import (
    AttemptExpectation,
    SessionStopCoordinator,
    SignalCaptureCleanupError,
    StopRefused,
    normalize_attempt,
    unit_name,
)
from issuer import IssueError, issue_job
from revoke_adapter import Context, SystemSample
from session_stopped import Sample, Task
from session_units import SYSTEM_UNITS, USER_UNITS
from test_projection_stack import Harness
from unit_measurement import MeasurementError, UnitMeasurement

ATTEMPT = "1" * 32
OTHER_ATTEMPT = "2" * 32
MANAGER = ":1.42"
SESSION = ("c2", 1000, "alice")
RUN = "a" * 32
BOOT = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
INVOCATION = bytes(range(1, 17))
JOB = "/org/freedesktop/systemd1/job/7"
UNIT_PATH = "/org/freedesktop/systemd1/unit/stop_2eservice"
START = 1_000_000
DEADLINE = 11_000_000
UNIT_DIR = Path(__file__).resolve().parents[1] / "units/systemd/user"
SIGNALS_PIN = "d665dd19b6fd211fedaf26cc33b7c43217b6d4e48904669d71524f95c1972765"
SIGNALS_PATH = "gio_signals.py"

ACCOUNT = Account("b" * 32, SESSION[1], SESSION[1], "/fixture")


def session_state():
    return {
        "uid": SESSION[1],
        "session": "active",
        "manager": "active",
        "units": dict.fromkeys(USER_UNITS, "inactive"),
    }


def stopped_inputs(invocation, attempt=ATTEMPT):
    context = Context(RUN, BOOT, ACCOUNT, attempt, invocation)
    system = SystemSample(context, dict.fromkeys(SYSTEM_UNITS, "inactive"), [], ())
    sample = Sample(
        ACCOUNT,
        BOOT,
        session_state(),
        (b"fixture", SESSION[1], 1, b"user"),
        [],
        Task("loaded", "inactive", "success", invocation),
        (),
    )
    return context, system, sample


class Variant:
    def __init__(self, signature, value):
        self.signature = signature
        self.value = value

    def unpack(self):
        return self.value


class FakeGLib:
    Variant = Variant

    class VariantType:
        @staticmethod
        def new(signature):
            return signature

    def __init__(self):
        self.now = START
        self.tick = 0
        self.stack = []
        self.bus = None
        glib = self

        class MainContext:
            def __init__(self):
                self.queue = deque()
                self.pops_fail = False

            def push_thread_default(self):
                glib.stack.append(self)

            def pop_thread_default(self):
                glib.stack.pop()
                if self.pops_fail:
                    raise RuntimeError("pop failed")

            def pending(self):
                if glib.bus is not None:
                    glib.bus.on_pending()
                return bool(self.queue)

            def iteration(self, may_block):
                self.queue.popleft()()

        self.MainContext = MainContext

    def get_monotonic_time(self):
        value = self.now
        self.now += self.tick
        return value


class FakeGio:
    class DBusCallFlags:
        NONE = 0

    class DBusSignalFlags:
        NONE = 0


class Bus:
    def __init__(self, glib, owner=MANAGER):
        self.glib = glib
        glib.bus = self
        self.owner = owner
        self.owner_reported = owner
        self.calls = []
        self.log = []
        self.subs = {}
        self.next_id = 1
        self.closed = False
        self.close_fails = False
        self.fail = {}
        self.fail_subscribe_at = None
        self.fail_unsubscribe = False
        self.hooks = {}
        self.removal = "after"
        self.removal_result = "done"
        self.removal_unit = None
        self.extra_removals = []
        self.is_closed_calls = 0
        self.late = []
        self.pending_calls = 0
        self.invocations = [INVOCATION, INVOCATION]
        self.props = {
            "LoadState": "loaded",
            "ActiveState": "inactive",
            "Result": "success",
        }
        self.jobs = []
        self.references = 0

    def on_pending(self):
        self.pending_calls += 1
        if self.late and self.pending_calls >= 2:
            thunks, self.late = self.late, []
            for sender, member, params, path in thunks:
                self.emit(sender, member, params, path)

    def signal_subscribe(self, sender, interface, member, path, arg0, flags, callback):
        self.log.append("signal_subscribe")
        if self.fail_subscribe_at == len(self.subs):
            raise RuntimeError("subscribe failed")
        identifier = self.next_id
        self.next_id += 1
        self.subs[identifier] = (
            sender,
            interface,
            member,
            path,
            arg0,
            callback,
            self.glib.stack[-1],
        )
        return identifier

    def signal_unsubscribe(self, identifier):
        self.log.append("signal_unsubscribe")
        if self.fail_unsubscribe:
            raise RuntimeError("unsubscribe failed")
        del self.subs[identifier]

    def emit(self, sender, member, params, path):
        signature = "(usss)" if member == "JobRemoved" else "(sss)"
        for (
            sub_sender,
            interface,
            sub_member,
            _,
            arg0,
            callback,
            context,
        ) in self.subs.values():
            if sub_member != member:
                continue
            if (
                sub_sender not in (None, sender)
                and sub_sender != "org.freedesktop.systemd1"
            ):
                continue
            if arg0 is not None and params[0] != arg0:
                continue
            context.queue.append(
                lambda cb=callback, i=interface: cb(
                    self, sender, path, i, member, Variant(signature, params)
                )
            )

    def close_sync(self, cancellable):
        self.log.append("close")
        if self.close_fails:
            raise RuntimeError("close failed")
        self.closed = True

    def is_closed(self):
        self.is_closed_calls += 1
        return self.closed

    def call_sync(self, destination, path, interface, method, parameters, *rest):
        self.calls.append((method, parameters.value if parameters else None))
        self.log.append(method)
        if method in self.hooks:
            self.hooks[method]()
        if method in self.fail:
            raise self.fail[method]
        value = parameters.value if parameters else ()
        if method == "GetNameOwner":
            return Variant("(s)", (self.owner_reported,))
        if method == "LoadUnit":
            return Variant("(o)", (UNIT_PATH,))
        if method == "RefUnit":
            self.references += 1
            return Variant("()", ())
        if method == "UnrefUnit":
            self.references -= 1
            return Variant("()", ())
        if method == "Get":
            name = value[1]
            if name == "InvocationID":
                item = self.invocations.pop(0) if self.invocations else INVOCATION
            else:
                item = self.props[name]
            return Variant("(v)", (Variant("v", item),))
        if method == "ListJobs":
            return Variant(
                "(a(usssoo))",
                (
                    [
                        (i, n, "start", "running", JOB, UNIT_PATH)
                        for i, n in enumerate(self.jobs)
                    ],
                ),
            )
        if method == "StartUnit":
            unit = value[0]
            params = (7, JOB, self.removal_unit or unit, self.removal_result)
            records = [
                (self.owner, "JobRemoved", extra, "/org/freedesktop/systemd1")
                for extra in (params, *self.extra_removals)
            ]
            for record in records:
                if self.removal == "before":
                    self.emit(*record)
                elif self.removal == "after":
                    self.late.append(record)
            return Variant("(o)", (JOB,))
        return Variant("()", ())


class Probe:
    def __init__(self):
        self.sessions = []
        self.pairs = []

    def session(self):
        return self.sessions.pop(0) if self.sessions else SESSION

    def pair(self):
        return self.pairs.pop(0) if self.pairs else ("inactive", "inactive")


class World:
    def __init__(self, test, deadline=DEADLINE):
        self.glib = FakeGLib()
        self.bus = Bus(self.glib)
        self.probe = Probe()
        self.storage = Harness()
        test.addCleanup(self.storage.doCleanups)
        self.storage.setUp()
        self.expectation = AttemptExpectation.create(
            run_id=RUN,
            boot=BOOT,
            session=SESSION,
            manager=MANAGER,
            attempt=ATTEMPT,
            deadline=deadline,
        )
        self.coordinator = SessionStopCoordinator(
            self.bus, self.expectation, self.probe, Gio=FakeGio, GLib=self.glib
        )

    def withdraw(self, sessions=None, **changes):
        storage = self.storage
        samples = iter(sessions) if sessions is not None else None

        def observed(index):
            storage.events.append(("context", "system", "session")[index])
            return stopped_inputs(self.coordinator.result.invocation.hex())[index]

        hooks = storage.hooks()
        callbacks = {
            "read_context": lambda: observed(0),
            "read_system": lambda: observed(1),
            "read_session": lambda: observed(2) if samples is None else next(samples),
            "revoke_authorization": hooks["revoke_authorization"],
            "stop_system": hooks["stop_system"],
            "refresh": hooks["refresh"],
        }
        callbacks.update(changes)
        try:
            self.withdrawal = self.coordinator.withdraw(
                storage.public, storage.private, storage.expected, storage.context,
                root_fd=storage.root_fd, account=ACCOUNT, **callbacks,
            )
        except projection.RevocationError as error:
            if isinstance(error.__cause__, StopRefused):
                raise error.__cause__
            raise
        return self.coordinator.result

    def assert_refused_and_retained(self, test, *, closed):
        self.storage.assert_retained()
        test.assertIs(self.bus.closed, closed)
        if closed:
            test.assertIn("close", self.bus.log)
            test.assertGreater(self.bus.is_closed_calls, 0)
        elif not self.bus.close_fails:
            test.assertNotIn("close", self.bus.log)


class SessionStopCoordinatorTests(unittest.TestCase):
    def assert_withdrawn(self, world):
        self.assertIs(type(world.withdrawal), projection.Withdrawal)
        storage = world.storage
        self.assertFalse((storage.public / projection.NAME).exists())
        self.assertFalse((storage.private / owner.ANCHOR).exists())
        self.assertEqual((storage.public / world.withdrawal.recovery_name).stat().st_ino,
                         storage.expected.inode)
        self.assertEqual(storage.events.count("system"), 2)
        self.assertEqual(storage.events.count("session"), 2)
        self.assertEqual(storage.events.count("refresh"), 1)
        self.assertEqual(world.bus.log.count("StartUnit"), 1)

    def test_happy_path_with_real_capture_and_evidence(self):
        world = World(self)
        result = world.withdraw()
        self.assert_withdrawn(world)
        self.assertEqual(result.invocation, INVOCATION)
        self.assertEqual(result.evidence.invocation, INVOCATION.hex())
        self.assertEqual(result.evidence.unit, unit_name(ATTEMPT))
        self.assertEqual(result.evidence.job, JOB)
        self.assertEqual(
            [row["kind"] for row in result.events],
            [
                "revoked",
                "system_stopped",
                "subscribed",
                "referenced",
                "submitted",
                "reply",
                "removed",
                "sample",
                "sample",
            ],
        )
        log = world.bus.log
        self.assertEqual(log[:3], ["signal_subscribe"] * 3)
        self.assertLess(log.index("RefUnit"), log.index("Subscribe"))
        self.assertLess(log.index("Subscribe"), log.index("StartUnit"))
        self.assertLess(log.index("StartUnit"), log.index("Unsubscribe"))
        self.assertLess(log.index("Unsubscribe"), log.index("UnrefUnit"))
        self.assertEqual(log.count("StartUnit"), 1)
        self.assertEqual(world.bus.references, 0)
        self.assertEqual(world.bus.subs, {})
        self.assertFalse(world.bus.closed)
        self.assertEqual(world.glib.stack, [])

    def test_invocation_is_never_known_before_the_run(self):
        world = World(self)
        self.assertIsNone(world.coordinator.result)
        self.assertFalse(hasattr(world.expectation, "invocation"))
        self.assertNotIn(INVOCATION.hex(), repr(world.expectation))
        world.withdraw()
        self.assertEqual(world.coordinator.result.invocation, INVOCATION)

    def test_job_removed_before_start_unit_reply(self):
        world = World(self)
        world.bus.removal = "before"
        result = world.withdraw()
        kinds = [row["kind"] for row in result.events]
        self.assertEqual(kinds[5:7], ["removed", "reply"])
        self.assert_withdrawn(world)

    def test_cleanup_failure_after_partial_subscription_discards_connection(self):
        world = World(self)
        world.bus.fail_subscribe_at = 1
        world.bus.fail_unsubscribe = True
        with self.assertRaises(StopRefused) as caught:
            world.withdraw()
        self.assertIsInstance(caught.exception.__cause__, SignalCaptureCleanupError)
        self.assertTrue(caught.exception.discard_connection)
        self.assertTrue(caught.exception.connection_closed)
        self.assertEqual(world.bus.calls, [])
        world.assert_refused_and_retained(self, closed=True)

    def test_body_failure_with_unsubscribe_failure_discards_connection(self):
        world = World(self)
        world.bus.fail["LoadUnit"] = RuntimeError("load failed")
        world.bus.fail_unsubscribe = True
        with self.assertRaises(StopRefused) as caught:
            world.withdraw()
        self.assertIsInstance(caught.exception.__cause__, SignalCaptureCleanupError)
        self.assertTrue(caught.exception.connection_closed)
        world.assert_refused_and_retained(self, closed=True)

    def test_ambiguous_start_unit_discards_connection(self):
        world = World(self)
        world.bus.fail["StartUnit"] = TimeoutError("lost reply")
        with self.assertRaises(StopRefused) as caught:
            world.withdraw()
        self.assertIsInstance(caught.exception.__cause__, IssueError)
        self.assertTrue(caught.exception.connection_closed)
        world.assert_refused_and_retained(self, closed=True)

    def test_unsubscribe_failure_discards_connection(self):
        world = World(self)
        world.bus.fail["Unsubscribe"] = RuntimeError("unsubscribe failed")
        with self.assertRaises(StopRefused) as caught:
            world.withdraw()
        self.assertTrue(caught.exception.discard_connection)
        world.assert_refused_and_retained(self, closed=True)

    def test_close_that_cannot_be_proven_still_refuses(self):
        world = World(self)
        world.bus.fail["StartUnit"] = RuntimeError("ambiguous")
        world.bus.close_fails = True
        with self.assertRaises(StopRefused) as caught:
            world.withdraw()
        self.assertFalse(caught.exception.connection_closed)
        self.assertTrue(caught.exception.discard_connection)
        self.assertTrue(world.coordinator.discarded)
        world.assert_refused_and_retained(self, closed=False)

    def test_null_invocation_refused(self):
        world = World(self)
        world.bus.invocations = [bytes(16), bytes(16)]
        with self.assertRaisesRegex(StopRefused, "sample incomplete"):
            world.withdraw()
        world.assert_refused_and_retained(self, closed=False)

    def test_invocation_unstable_between_samples_refused(self):
        world = World(self)
        world.bus.invocations = [INVOCATION, bytes(range(2, 18))]
        with self.assertRaisesRegex(StopRefused, "invocation changed"):
            world.withdraw()
        world.assert_refused_and_retained(self, closed=False)

    def test_invocation_divergent_from_session_refused(self):
        world = World(self)
        _, _, sample = stopped_inputs(INVOCATION.hex())
        other = replace(sample, task=replace(sample.task, invocation="d" * 32))
        with self.assertRaises(RuntimeError):
            world.withdraw(sessions=(other, other))
        world.assert_refused_and_retained(self, closed=False)

    def test_job_path_without_job_removed_times_out_and_discards(self):
        world = World(self)
        world.bus.removal = "never"
        world.bus.hooks["StartUnit"] = lambda: setattr(world.glib, "tick", 1_000_000)
        with self.assertRaises(StopRefused) as caught:
            world.withdraw()
        self.assertIsInstance(
            caught.exception.__cause__, (IssueError, MeasurementError)
        )
        self.assertTrue(caught.exception.discard_connection)
        world.assert_refused_and_retained(self, closed=True)

    def assert_ambiguous_correlation(self, world, message):
        with self.assertRaisesRegex(StopRefused, message) as caught:
            world.withdraw()
        self.assertTrue(caught.exception.discard_connection)
        self.assertTrue(caught.exception.connection_closed)
        self.assertNotIn("Unsubscribe", world.bus.log[world.bus.log.index("close") :])
        world.assert_refused_and_retained(self, closed=True)

    def test_job_removed_for_another_unit_discards_connection(self):
        for mode in ("before", "after"):
            with self.subTest(mode=mode):
                world = World(self)
                world.bus.removal = mode
                world.bus.removal_unit = unit_name(OTHER_ATTEMPT)
                self.assert_ambiguous_correlation(world, "uniquely match")

    def test_duplicate_job_removed_discards_connection(self):
        for mode in ("before", "after"):
            with self.subTest(mode=mode):
                world = World(self)
                world.bus.removal = mode
                world.bus.extra_removals = [(7, JOB, unit_name(ATTEMPT), "done")]
                self.assert_ambiguous_correlation(world, "uniquely match")

    def test_second_job_for_the_same_unit_discards_connection(self):
        other_job = "/org/freedesktop/systemd1/job/8"
        for mode in ("before", "after"):
            with self.subTest(mode=mode):
                world = World(self)
                world.bus.removal = mode
                world.bus.extra_removals = [(8, other_job, unit_name(ATTEMPT), "done")]
                self.assert_ambiguous_correlation(world, "uniquely match")

    def test_job_path_reused_by_another_unit_discards_connection(self):
        world = World(self)
        world.bus.removal = "before"
        world.bus.extra_removals = [(7, JOB, unit_name(OTHER_ATTEMPT), "done")]
        self.assert_ambiguous_correlation(world, "uniquely match")

    def test_result_other_than_done_refused(self):
        for result in ("failed", "canceled", "timeout"):
            with self.subTest(result=result):
                world = World(self)
                world.bus.removal_result = result
                with self.assertRaisesRegex(StopRefused, "result"):
                    world.withdraw()
                world.assert_refused_and_retained(self, closed=False)

    def test_manager_owner_change_refused_and_discarded(self):
        world = World(self)
        world.bus.hooks["StartUnit"] = lambda: world.bus.emit(
            "org.freedesktop.DBus",
            "NameOwnerChanged",
            (MANAGER, MANAGER, ":1.99"),
            "/org/freedesktop/DBus",
        )
        with self.assertRaisesRegex(StopRefused, "owner changed") as caught:
            world.withdraw()
        self.assertTrue(caught.exception.discard_connection)
        world.assert_refused_and_retained(self, closed=True)

    def test_owner_observed_by_measurement_changing_is_discarded(self):
        world = World(self)
        world.bus.hooks["StartUnit"] = lambda: setattr(
            world.bus, "owner_reported", ":1.99"
        )
        with self.assertRaises(StopRefused) as caught:
            world.withdraw()
        self.assertIsInstance(caught.exception.__cause__, MeasurementError)
        self.assertTrue(caught.exception.discard_connection)
        world.assert_refused_and_retained(self, closed=True)

    def test_signal_from_another_sender_is_ignored(self):
        world = World(self)
        world.bus.removal = "never"
        world.bus.hooks["StartUnit"] = lambda: (
            setattr(world.glib, "tick", 1_000_000),
            world.bus.emit(
                ":1.66",
                "JobRemoved",
                (7, JOB, unit_name(ATTEMPT), "done"),
                "/org/freedesktop/systemd1",
            ),
        )
        with self.assertRaises(StopRefused):
            world.withdraw()
        world.assert_refused_and_retained(self, closed=True)

    def test_session_change_between_samples_refused(self):
        world = World(self)
        world.probe.sessions = [SESSION, ("c3", 1000, "alice")]
        with self.assertRaisesRegex(StopRefused, "sample incomplete"):
            world.withdraw()
        world.assert_refused_and_retained(self, closed=False)

    def test_pending_session_disabled_job_refused(self):
        world = World(self)
        world.bus.jobs = ["luminusos-snapd-session-disabled.service"]
        with self.assertRaisesRegex(StopRefused, "sample incomplete"):
            world.withdraw()
        world.assert_refused_and_retained(self, closed=False)

    def test_pending_stop_unit_or_pair_job_refused(self):
        for jobs in ([unit_name(ATTEMPT)], ["snapd.session-agent.socket"]):
            with self.subTest(jobs=jobs):
                world = World(self)
                world.bus.jobs = jobs
                with self.assertRaises(StopRefused):
                    world.withdraw()
                world.assert_refused_and_retained(self, closed=False)

    def test_pair_still_active_refused(self):
        world = World(self)
        world.probe.pairs = [("inactive", "active"), ("inactive", "active")]
        with self.assertRaises(StopRefused):
            world.withdraw()
        world.assert_refused_and_retained(self, closed=False)

    def test_unit_not_inactive_refused(self):
        world = World(self)
        world.bus.props["ActiveState"] = "active"
        with self.assertRaises(StopRefused):
            world.withdraw()
        world.assert_refused_and_retained(self, closed=False)

    def test_deadline_expiring_during_run_discards_connection(self):
        world = World(self, deadline=START + 5_000_000)
        world.glib.tick = 400_000
        with self.assertRaises(StopRefused) as caught:
            world.withdraw()
        self.assertTrue(caught.exception.discard_connection)
        world.assert_refused_and_retained(self, closed=True)

    def test_deadline_already_expired_never_touches_connection(self):
        world = World(self, deadline=START)
        with self.assertRaisesRegex(StopRefused, "expired"):
            world.withdraw()
        self.assertEqual(world.bus.log, [])
        world.assert_refused_and_retained(self, closed=False)

    def test_invalid_deadlines_rejected(self):
        for value in (
            True,
            False,
            0,
            -1,
            float("nan"),
            float("inf"),
            -float("inf"),
            1.5,
            "9",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                AttemptExpectation.create(
                    run_id=RUN,
                    boot=BOOT,
                    session=SESSION,
                    manager=MANAGER,
                    attempt=ATTEMPT,
                    deadline=value,
                )

    def test_expectation_rejects_malformed_fields(self):
        base = {
            "run_id": RUN,
            "boot": BOOT,
            "session": SESSION,
            "manager": MANAGER,
            "attempt": ATTEMPT,
            "deadline": DEADLINE,
        }
        for field, value in (
            ("run_id", ""),
            ("run_id", None),
            ("boot", "bad boot"),
            ("manager", "org.freedesktop.systemd1"),
            ("manager", ":1"),
            ("session", ["c2", 1000, "alice"]),
            ("session", ("c2", True, "alice")),
            ("session", ("c2", 0, "alice")),
            ("session", ("", 1000, "alice")),
            ("attempt", "0" * 32),
            ("attempt", "G" * 32),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                AttemptExpectation.create(**{**base, field: value})
        with self.assertRaises(ValueError):
            AttemptExpectation(
                RUN, BOOT, SESSION, MANAGER, ATTEMPT, unit_name(OTHER_ATTEMPT), DEADLINE
            )
        with self.assertRaises(ValueError):
            AttemptExpectation(
                RUN,
                BOOT,
                SESSION,
                MANAGER,
                str(uuid.UUID(hex=ATTEMPT)),
                unit_name(ATTEMPT),
                DEADLINE,
            )

    def test_expectation_derives_unit_from_normalized_attempt(self):
        canonical = str(uuid.UUID(hex=ATTEMPT))
        expectation = AttemptExpectation.create(
            run_id=RUN,
            boot=BOOT,
            session=SESSION,
            manager=MANAGER,
            attempt=canonical,
            deadline=DEADLINE,
        )
        self.assertEqual(expectation.attempt, ATTEMPT)
        self.assertEqual(expectation.unit, f"luminusos-snapd-stop@{ATTEMPT}.service")

    def test_steps_must_be_recorded_in_order_before_any_bus_use(self):
        world = World(self)
        with self.assertRaises(StopRefused):
            world.coordinator.mark_system_stopped()
        with self.assertRaises(StopRefused):
            world.coordinator.stop_session()
        self.assertEqual(world.bus.log, [])
        world = World(self)
        world.coordinator.mark_revoked()
        with self.assertRaises(StopRefused):
            world.coordinator.mark_revoked()
        with self.assertRaises(StopRefused):
            world.coordinator.stop_session()
        self.assertEqual(world.bus.log, [])

    def test_coordinator_is_single_use(self):
        world = World(self)
        world.withdraw()
        with self.assertRaises(StopRefused):
            world.coordinator.stop_session()
        self.assertEqual(world.bus.log.count("StartUnit"), 1)

    def verified_world(self):
        world = World(self)
        result = world.withdraw()
        return world, result, stopped_inputs(result.invocation.hex())

    def test_verify_attempt_accepts_the_complete_stopped_state(self):
        world, result, (context, system, sample) = self.verified_world()
        verify = world.coordinator.verify_attempt
        self.assertTrue(verify(context, (system, system), (sample, sample)))
        canonical = str(uuid.UUID(hex=ATTEMPT))
        context, system, sample = stopped_inputs(result.invocation.hex(), canonical)
        self.assertTrue(verify(context, (system, system), (sample, sample)))

    def test_verify_attempt_refuses_divergent_expectation(self):
        world, _, (context, system, sample) = self.verified_world()
        verify = world.coordinator.verify_attempt
        other_account = Account("c" * 32, 1001, 1001, "/fixture")
        for name, value in (
            ("run_id", "b" * 32),
            ("boot", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
            ("attempt", OTHER_ATTEMPT),
            ("attempt", "synthetic"),
            ("invocation", "d" * 32),
            ("invocation", None),
            ("account", other_account),
            ("account", None),
        ):
            with self.subTest(name=name):
                expected = replace(context)
                object.__setattr__(expected, name, value)
                self.assertFalse(verify(expected, (system, system), (sample, sample)))
        self.assertFalse(verify(None, (system, system), (sample, sample)))
        self.assertFalse(
            verify(SimpleNamespace(**vars(context)), (system, system), (sample, sample))
        )

    def test_verify_attempt_refuses_missing_or_malformed_samples(self):
        world, _, (context, system, sample) = self.verified_world()
        verify = world.coordinator.verify_attempt
        for systems, sessions in (
            ((None, None), (sample, sample)),
            ((system, system), (None, None)),
            ((None, None), (None, None)),
            ((system, None), (sample, sample)),
            ((system, system), (sample, None)),
            ([system, system], (sample, sample)),
            ((system, system), [sample, sample]),
            ((system,), (sample, sample)),
            ((system, system), (sample,)),
            ((system, system, system), (sample, sample)),
            ((system, system), None),
            (None, (sample, sample)),
            ((SimpleNamespace(**vars(system)),) * 2, (sample, sample)),
            ((system, system), (SimpleNamespace(**vars(sample)),) * 2),
        ):
            with self.subTest(systems=systems, sessions=sessions):
                self.assertFalse(verify(context, systems, sessions))

    def test_verify_attempt_refuses_identical_invalid_system_samples(self):
        world, _, (context, system, sample) = self.verified_world()
        other_context = replace(context, run_id="b" * 32)
        active = dict.fromkeys(SYSTEM_UNITS, "inactive") | {"snapd.service": "active"}
        for name, changes in (
            ("other context", {"context": other_context}),
            ("no context", {"context": None}),
            ("empty units", {"units": {}}),
            ("missing unit", {"units": dict.fromkeys(SYSTEM_UNITS[:2], "inactive")}),
            ("extra unit", {"units": {**system.units, "other.service": "inactive"}}),
            ("active unit", {"units": active}),
            ("units not a dict", {"units": list(SYSTEM_UNITS)}),
            ("processes remain", {"processes": [("snapd", 10)]}),
            ("processes not a list", {"processes": ()}),
            ("residue remains", {"residue": ("/run/snapd.socket",)}),
            ("residue not a tuple", {"residue": []}),
        ):
            with self.subTest(name=name):
                bad = replace(system, **changes)
                self.assertFalse(
                    world.coordinator.verify_attempt(
                        context, (bad, bad), (sample, sample)
                    )
                )

    def test_verify_attempt_refuses_identical_invalid_session_samples(self):
        world, _, (context, system, sample) = self.verified_world()
        other_account = Account("c" * 32, 1001, 1001, "/fixture")
        state = session_state()
        for name, changes in (
            ("other account", {"account": other_account}),
            ("other boot", {"boot": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}),
            (
                "state missing key",
                {"state": {k: v for k, v in state.items() if k != "uid"}},
            ),
            ("state extra key", {"state": {**state, "extra": 1}}),
            ("state other uid", {"state": {**state, "uid": 1001}}),
            ("state bool uid", {"state": {**state, "uid": True}}),
            ("state empty session", {"state": {**state, "session": ""}}),
            ("state empty manager", {"state": {**state, "manager": ""}}),
            (
                "state units active",
                {
                    "state": {
                        **state,
                        "units": {**state["units"], USER_UNITS[0]: "active"},
                    }
                },
            ),
            (
                "state units missing",
                {"state": {**state, "units": {USER_UNITS[0]: "inactive"}}},
            ),
            ("state not a dict", {"state": None}),
            ("observation none", {"observation": None}),
            ("observation short", {"observation": (b"x", SESSION[1], 1)}),
            ("observation empty", {"observation": (b"", SESSION[1], 1, b"u")}),
            ("observation uid", {"observation": (b"x", 1001, 1, b"u")}),
            ("observation pid", {"observation": (b"x", SESSION[1], 0, b"u")}),
            ("processes remain", {"processes": [("agent", 20)]}),
            (
                "residue remains",
                {"residue": ("/run/user/1000/snapd-session-agent.socket",)},
            ),
            ("task load", {"task": replace(sample.task, load="not-found")}),
            ("task active", {"task": replace(sample.task, active="active")}),
            ("task result", {"task": replace(sample.task, result="failed")}),
            ("task invocation", {"task": replace(sample.task, invocation="d" * 32)}),
            ("task none", {"task": None}),
        ):
            with self.subTest(name=name):
                bad = replace(sample, **changes)
                self.assertFalse(
                    world.coordinator.verify_attempt(
                        context, (system, system), (bad, bad)
                    )
                )

    def test_verify_attempt_enforces_closed_session_and_manager_states(self):
        world, _, (context, system, sample) = self.verified_world()
        verify = world.coordinator.verify_attempt
        for key, accepted, rejected in (
            (
                "session",
                ("active", "online"),
                ("unknown", "closing", "ACTIVE", "offline"),
            ),
            ("manager", ("active",), ("unknown", "closing", "online", "Active")),
        ):
            for value in accepted:
                with self.subTest(key=key, accepted=value):
                    good = replace(sample, state={**sample.state, key: value})
                    self.assertTrue(verify(context, (system, system), (good, good)))
            for value in (*rejected, "", None, 1, b"active", ["active"]):
                with self.subTest(key=key, rejected=value):
                    bad = replace(sample, state={**sample.state, key: value})
                    self.assertFalse(verify(context, (system, system), (bad, bad)))

    def test_verify_attempt_refuses_session_divergence_outside_task(self):
        world, _, (context, system, sample) = self.verified_world()
        state = session_state()
        for name, changes in (
            ("state", {"state": {**state, "session": "closing"}}),
            ("observation", {"observation": (b"fixture", SESSION[1], 2, b"user")}),
            ("boot", {"boot": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}),
            ("account", {"account": Account("c" * 32, 1001, 1001, "/fixture")}),
            ("processes", {"processes": [("agent", 20)]}),
            ("residue", {"residue": ("leftover",)}),
        ):
            with self.subTest(name=name):
                self.assertFalse(
                    world.coordinator.verify_attempt(
                        context, (system, system), (sample, replace(sample, **changes))
                    )
                )
                self.assertFalse(
                    world.coordinator.verify_attempt(
                        context, (system, system), (replace(sample, **changes), sample)
                    )
                )

    def test_verify_attempt_refuses_system_divergence(self):
        world, _, (context, system, sample) = self.verified_world()
        other = replace(system, units={**system.units, "snapd.service": "active"})
        self.assertFalse(
            world.coordinator.verify_attempt(context, (system, other), (sample, sample))
        )

    def test_verify_attempt_refuses_when_the_account_uid_leaves_the_session(self):
        world, _, (context, system, sample) = self.verified_world()
        account = Account("c" * 32, 1001, 1001, "/fixture")
        context = replace(context, account=account)
        system = replace(system, context=context)
        state = {**session_state(), "uid": 1001}
        sample = replace(
            sample,
            account=account,
            state=state,
            observation=(b"fixture", 1001, 1, b"user"),
        )
        self.assertFalse(
            world.coordinator.verify_attempt(
                context, (system, system), (sample, sample)
            )
        )

    def test_verify_attempt_refuses_after_the_deadline(self):
        world, _, (context, system, sample) = self.verified_world()
        world.glib.now = DEADLINE + 1
        self.assertFalse(
            world.coordinator.verify_attempt(
                context, (system, system), (sample, sample)
            )
        )

    def test_verify_attempt_refuses_without_successful_run(self):
        world = World(self)
        context, system, sample = stopped_inputs("a" * 32)
        verify = world.coordinator.verify_attempt
        self.assertFalse(verify(context, (system, system), (sample, sample)))
        world.bus.fail["StartUnit"] = RuntimeError("ambiguous")
        with self.assertRaises(RuntimeError):
            world.withdraw()
        self.assertFalse(verify(context, (system, system), (sample, sample)))

    def test_verify_attempt_refuses_tampered_evidence(self):
        world, result, (context, system, sample) = self.verified_world()
        result.events[-1]["invocation"] = bytes(16)
        self.assertFalse(
            world.coordinator.verify_attempt(
                context, (system, system), (sample, sample)
            )
        )

    def test_uses_the_pinned_reference_implementations(self):
        import coordinator

        self.assertTrue(coordinator.GioSignalCapture.__module__ == "_snapd_lab_signals")
        self.assertEqual(coordinator._evidence.__name__, "_snapd_lab_evidence")
        with self.assertRaises(ImportError):
            _sources.load(
                "_snapd_lab_bad_pin", "gio_signals.py", "0" * 64
            )
        self.assertNotIn("_snapd_lab_bad_pin", sys.modules)


class SourcesTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(self.forget, "_snapd_lab_regression")

    @staticmethod
    def forget(name):
        sys.modules.pop(name, None)

    def test_preinjected_module_is_refused(self):
        name = "_snapd_lab_regression"
        fake = ModuleType(name)
        sys.modules[name] = fake
        with self.assertRaises(ImportError):
            _sources.load(name, SIGNALS_PATH, SIGNALS_PIN)
        self.assertIs(sys.modules[name], fake)

    def test_authenticated_module_is_reused(self):
        name = "_snapd_lab_regression"
        first = _sources.load(name, SIGNALS_PATH, SIGNALS_PIN)
        self.assertIs(_sources.load(name, SIGNALS_PATH, SIGNALS_PIN), first)

    def test_replaced_authenticated_module_is_refused(self):
        name = "_snapd_lab_regression"
        _sources.load(name, SIGNALS_PATH, SIGNALS_PIN)
        fake = ModuleType(name)
        sys.modules[name] = fake
        with self.assertRaises(ImportError):
            _sources.load(name, SIGNALS_PATH, SIGNALS_PIN)
        self.assertIs(sys.modules[name], fake)

    def test_cached_module_is_refused_for_a_different_pin(self):
        name = "_snapd_lab_regression"
        _sources.load(name, SIGNALS_PATH, SIGNALS_PIN)
        with self.assertRaises(ImportError):
            _sources.load(name, SIGNALS_PATH, "0" * 64)
        with self.assertRaises(ImportError):
            _sources.load(name, SIGNALS_PATH)

    def test_unpinned_cache_is_not_accepted_as_pinned(self):
        name = "_snapd_lab_regression"
        _sources.load(name, SIGNALS_PATH)
        with self.assertRaises(ImportError):
            _sources.load(name, SIGNALS_PATH, SIGNALS_PIN)

    def test_wrong_pin_leaves_nothing_behind(self):
        with self.assertRaises(ImportError):
            _sources.load("_snapd_lab_regression", SIGNALS_PATH, "0" * 64)
        self.assertNotIn("_snapd_lab_regression", sys.modules)


class ProjectionContractTests(unittest.TestCase):
    def test_real_samples_pass_the_real_adapter_and_the_coordinator(self):
        world = World(self)
        world.coordinator.mark_revoked()
        world.coordinator.mark_system_stopped()
        result = world.coordinator.stop_session()
        context, system, sample = stopped_inputs(result.invocation.hex())
        revoke_adapter._confirm_stopped(
            context,
            lambda: context,
            lambda: system,
            lambda: sample,
            world.coordinator.verify_attempt,
        )
        self.assertTrue(
            world.coordinator.verify_attempt(
                context, (system, system), (sample, sample)
            )
        )

    def test_closed_state_sets_match_the_real_contract(self):
        self.assertEqual(session_units.SESSION_STATES, ("active", "online"))
        self.assertEqual(session_units.MANAGER_STATES, ("active",))

    def test_coordinator_and_real_adapter_agree_on_session_and_manager(self):
        world = World(self)
        world.coordinator.mark_revoked()
        world.coordinator.mark_system_stopped()
        result = world.coordinator.stop_session()
        context, system, sample = stopped_inputs(result.invocation.hex())
        for key, value in (
            ("session", "active"),
            ("session", "online"),
            ("session", "unknown"),
            ("session", "closing"),
            ("session", ""),
            ("manager", "active"),
            ("manager", "online"),
            ("manager", "unknown"),
            ("manager", "closing"),
        ):
            with self.subTest(key=key, value=value):
                changed = replace(sample, state={**sample.state, key: value})
                try:
                    revoke_adapter._confirm_stopped(
                        context,
                        lambda: context,
                        lambda: system,
                        lambda changed=changed: changed,
                        lambda *_: True,
                    )
                except revoke_adapter.RevocationError:
                    adapter_accepts = False
                else:
                    adapter_accepts = True
                ours = world.coordinator.verify_attempt(
                    context, (system, system), (changed, changed)
                )
                self.assertEqual(ours, adapter_accepts)

    def test_none_samples_are_refused_by_the_coordinator_itself(self):
        world = World(self)
        world.coordinator.mark_revoked()
        world.coordinator.mark_system_stopped()
        result = world.coordinator.stop_session()
        context, _, sample = stopped_inputs(result.invocation.hex())
        verify = world.coordinator.verify_attempt
        self.assertFalse(verify(context, (None, None), (sample, sample)))
        self.assertFalse(verify(context, (None, None), (None, None)))


class UnitMeasurementTests(unittest.TestCase):
    def setUp(self):
        self.glib = FakeGLib()
        self.bus = Bus(self.glib)

    def measure(self):
        return UnitMeasurement(
            self.bus, MANAGER, ATTEMPT, DEADLINE, Gio=FakeGio, GLib=self.glib
        )

    def test_two_samples_from_one_retained_reference(self):
        measurement = self.measure()
        with measurement:
            self.assertTrue(measurement.reference_owned)
            self.assertEqual(measurement.unit_path, UNIT_PATH)
            measurement.sample()
            self.assertEqual(measurement.pending_jobs(), ())
            measurement.sample()
        first, second = measurement.observations
        self.assertEqual(first.unit_name, unit_name(ATTEMPT))
        self.assertEqual(
            (first.unit_path, first.invocation_id), (UNIT_PATH, INVOCATION)
        )
        self.assertEqual(second.invocation_id, INVOCATION)
        self.assertFalse(measurement.reference_owned)
        loads = [
            call
            for call in self.bus.calls
            if call[0] in ("LoadUnit", "RefUnit", "UnrefUnit")
        ]
        self.assertEqual(
            [call[0] for call in loads], ["LoadUnit", "RefUnit", "UnrefUnit"]
        )
        self.assertTrue(all(call[1] == (unit_name(ATTEMPT),) for call in loads))

    def test_pending_jobs_lists_unit_names(self):
        self.bus.jobs = ["a.service", "b.service"]
        measurement = self.measure()
        with measurement:
            self.assertEqual(measurement.pending_jobs(), ("a.service", "b.service"))

    def test_pending_jobs_requires_open_measurement(self):
        with self.assertRaises(RuntimeError):
            self.measure().pending_jobs()

    def test_pending_jobs_failure_requests_discard(self):
        self.bus.fail["ListJobs"] = RuntimeError("boom")
        with (
            self.assertRaises(MeasurementError) as caught,
            self.measure() as measurement,
        ):
            measurement.pending_jobs()
        self.assertTrue(caught.exception.discard_connection)

    def test_owner_change_requests_discard(self):
        measurement = self.measure()
        with self.assertRaises(MeasurementError) as caught, measurement:
            self.bus.owner_reported = ":1.99"
            measurement.sample()
            measurement.pending_jobs()
        self.assertTrue(caught.exception.discard_connection)

    def test_unref_failure_requests_discard(self):
        self.bus.fail["UnrefUnit"] = RuntimeError("unref failed")
        with (
            self.assertRaises(MeasurementError) as caught,
            self.measure() as measurement,
        ):
            measurement.sample()
        self.assertTrue(caught.exception.discard_connection)

    def test_shared_deadline_applies_to_every_call(self):
        measurement = self.measure()
        self.glib.now = DEADLINE
        with self.assertRaises(MeasurementError):
            measurement.__enter__()


class IssuerTests(unittest.TestCase):
    def setUp(self):
        self.glib = FakeGLib()
        self.bus = Bus(self.glib)

    def test_one_canonical_request_and_cleanup(self):
        operation = issue_job(
            self.bus, MANAGER, ATTEMPT, DEADLINE, Gio=FakeGio, GLib=self.glib
        )
        with operation as job:
            self.assertEqual(job, JOB)
        self.assertEqual(
            [call[0] for call in self.bus.calls],
            ["Subscribe", "StartUnit", "Unsubscribe"],
        )
        self.assertEqual(self.bus.calls[1][1], (unit_name(ATTEMPT), "fail"))
        with self.assertRaises(RuntimeError), operation:
            pass

    def test_unsubscribe_failure_requests_discard(self):
        self.bus.fail["Unsubscribe"] = RuntimeError("unsubscribe")
        operation = issue_job(
            self.bus, MANAGER, ATTEMPT, DEADLINE, Gio=FakeGio, GLib=self.glib
        )
        with self.assertRaises(IssueError) as error, operation:
            pass
        self.assertTrue(error.exception.discard_connection)

    def test_start_failure_unsubscribes_and_requests_discard(self):
        self.bus.fail["StartUnit"] = RuntimeError("start")
        operation = issue_job(
            self.bus, MANAGER, ATTEMPT, DEADLINE, Gio=FakeGio, GLib=self.glib
        )
        with self.assertRaises(IssueError) as error, operation:
            pass
        self.assertTrue(error.exception.discard_connection)
        self.assertEqual([call[0] for call in self.bus.calls][-1], "Unsubscribe")

    def test_invalid_deadlines_rejected(self):
        for value in (True, 0, -1, float("nan"), float("inf"), -float("inf")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                issue_job(
                    self.bus, MANAGER, ATTEMPT, value, Gio=FakeGio, GLib=self.glib
                )
            with self.subTest(measurement=value), self.assertRaises(ValueError):
                UnitMeasurement(
                    self.bus, MANAGER, ATTEMPT, value, Gio=FakeGio, GLib=self.glib
                )

    def test_invalid_attempts_rejected(self):
        for value in (None, "", "0" * 32, "A" * 32):
            with self.subTest(value=value), self.assertRaises(ValueError):
                issue_job(
                    self.bus, MANAGER, value, DEADLINE, Gio=FakeGio, GLib=self.glib
                )


class AttemptTests(unittest.TestCase):
    def test_normalizes_uuid_and_hex(self):
        value = "12345678-1234-5678-1234-567812345678"
        expected = value.replace("-", "")
        self.assertEqual(normalize_attempt(value), expected)
        self.assertEqual(normalize_attempt(uuid.UUID(value)), expected)
        self.assertEqual(normalize_attempt(expected), expected)
        self.assertEqual(
            unit_name(expected), f"luminusos-snapd-stop@{expected}.service"
        )

    def test_rejects_invalid_attempts(self):
        for value in (
            None,
            True,
            1,
            b"1" * 32,
            "",
            "0" * 32,
            "A" * 32,
            "g" * 32,
            "1" * 31,
            "1" * 32 + "\n",
            "12345678-1234-5678-1234-567812345678\n",
            str(uuid.UUID(hex="a" * 32)).upper(),
            uuid.UUID(int=0),
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_attempt(value)


class StopUnitFileTests(unittest.TestCase):
    def setUp(self):
        self.text = (UNIT_DIR / "luminusos-snapd-stop@.service").read_text(
            encoding="utf-8"
        )
        self.sections = {}
        current = None
        for line in self.text.splitlines():
            if not line.strip():
                continue
            header = re.fullmatch(r"\[([A-Za-z]+)\]", line)
            if header:
                current = self.sections.setdefault(header.group(1), [])
            else:
                current.append(tuple(line.split("=", 1)))

    def test_only_unit_and_service_sections(self):
        self.assertEqual(set(self.sections), {"Unit", "Service"})
        self.assertNotIn("Install", self.sections)

    def test_oneshot_without_remain_after_exit_or_restart(self):
        service = dict(self.sections["Service"])
        self.assertEqual(service["Type"], "oneshot")
        for forbidden in ("RemainAfterExit", "Restart", "ExecStop", "ExecStartPost"):
            self.assertNotIn(forbidden, service)

    def test_exec_start_stops_exactly_the_socket_and_service_pair(self):
        starts = [
            value for key, value in self.sections["Service"] if key == "ExecStart"
        ]
        self.assertEqual(
            starts,
            [
                (
                    "/usr/bin/systemctl --user stop snapd.session-agent.socket "
                    "snapd.session-agent.service"
                )
            ],
        )

    def test_instance_name_matches_coordinator_template(self):
        self.assertTrue(unit_name(ATTEMPT).startswith("luminusos-snapd-stop@"))
        self.assertTrue(unit_name(ATTEMPT).endswith(".service"))
        self.assertTrue((UNIT_DIR / "luminusos-snapd-stop@.service").is_file())
        description = dict(self.sections["Unit"])["Description"]
        self.assertIn("%i", description)


if __name__ == "__main__":
    unittest.main()
