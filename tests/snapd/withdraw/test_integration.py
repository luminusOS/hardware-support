import fcntl
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import fields, make_dataclass, replace
from unittest.mock import patch

import owner
import projection
import revoke_adapter
import source_set
from collector import Identity
from session_stopped import Sample, Task
from test_coordinator import (
    ATTEMPT,
    BOOT,
    INVOCATION,
    RUN,
    World,
    session_state,
    stopped_inputs,
)
from test_projection_stack import Harness


def lookalike(value):
    cls = make_dataclass(type(value).__name__, [f.name for f in fields(value)], frozen=True)
    return cls(**vars(value))


class VerificationTests(Harness):
    def test_equal_fields_are_not_a_proof_of_type(self):
        world = World(self)
        stop = world.coordinator
        stop.mark_revoked()
        stop.mark_system_stopped()
        invocation = stop.stop_session().invocation.hex()
        account = Identity("b" * 32, 1000, 1000, "/fixture")
        context = revoke_adapter.Context(RUN, BOOT, account, ATTEMPT, invocation)
        system = replace(self.system, context=context)
        session = Sample(account, BOOT, session_state(), (b"a", 1000, 1, b"b"),
                         [], Task("loaded", "inactive", "success", invocation), ())

        def verify(ctx=context, sys=system, user=session):
            return stop.verify_attempt(ctx, (sys, sys), (user, user))

        self.assertTrue(verify())
        with self.subTest("context"):
            fake = lookalike(context)
            self.assertFalse(verify(fake, replace(system, context=fake)))
        with self.subTest("system"):
            self.assertFalse(verify(sys=lookalike(system)))
        with self.subTest("session"):
            self.assertFalse(verify(user=lookalike(session)))
        with self.subTest("task"):
            self.assertFalse(verify(user=replace(session, task=lookalike(session.task))))
        for invalid in (lookalike(account), replace(account)):
            with self.subTest(account=type(invalid)):
                if type(invalid) is Identity:
                    object.__setattr__(invalid, "gid", 0)
                ctx = replace(context)
                object.__setattr__(ctx, "account", invalid)
                self.assertFalse(verify(ctx, replace(system, context=ctx),
                                        replace(session, account=invalid)))


    def test_bad_samples_retain_both_links(self):
        for case in ("system", "session", "task", "account"):
            with self.subTest(case=case):
                world = World(self)
                _, system, sample = stopped_inputs(INVOCATION.hex())
                if case == "system":
                    system = lookalike(system)
                elif case == "session":
                    sample = lookalike(sample)
                elif case == "task":
                    sample = replace(sample, task=lookalike(sample.task))
                else:
                    sample = replace(sample, account=replace(sample.account))
                    object.__setattr__(sample.account, "gid", 0)
                with self.assertRaises(projection.RevocationError):
                    world.withdraw(read_system=lambda s=system: s, read_session=lambda s=sample: s)
                world.storage.assert_retained()

    def test_failed_refresh_keeps_recovery_and_anchor(self):
        world = World(self)
        world.storage.refresh_result = False
        with self.assertRaises(projection.RevocationError) as caught:
            world.withdraw()
        storage = world.storage
        self.assertTrue(caught.exception.recovery_name.startswith(projection.RECOVERY_PREFIX))
        self.assertFalse((storage.public / projection.NAME).exists())
        self.assertTrue((storage.private / owner.ANCHOR).samefile(
            storage.public / caught.exception.recovery_name))
        self.assertEqual(storage.events.count("refresh"), 1)


class ConcurrencyTests(Harness):
    def test_competitor_cannot_pass_precheck_then_use_a_forgotten_receipt(self):
        barrier = threading.Barrier(2, timeout=5)
        original = projection.require_published
        first = threading.get_ident()

        def pause_after_precheck(*args):
            original(*args)
            if threading.get_ident() != first:
                barrier.wait()
                barrier.wait()

        with patch.object(projection, "require_published", pause_after_precheck), \
                ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(self.withdraw)
            barrier.wait()
            try:
                self.withdraw()
            except projection.RevocationError:
                pass
            finally:
                barrier.wait()
            try:
                pending.result(timeout=5)
            except projection.RevocationError:
                pass
        self.assertEqual(self.events.count("revoke"), 1)
        self.assertEqual(self.events.count("refresh"), 1)
        self.assertFalse((self.private / owner.ANCHOR).exists())
        self.assertEqual(revoke_adapter._RECEIPTS, {})

    def test_exclusive_from_recheck_through_refresh(self):
        barrier = threading.Barrier(2, timeout=5)
        recheck = source_set.recheck
        locked = []
        seen = []

        def try_writer():
            for _ in range(3):
                barrier.wait()
                fd = os.open(self.public, projection.DIRECTORY_FLAGS)
                try:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        locked.append(True)
                    else:
                        locked.append(False)
                finally:
                    os.close(fd)
                    barrier.wait()

        def checked(*args):
            result = recheck(*args)
            seen.append(result)
            if len(seen) >= 2:
                barrier.wait()
                barrier.wait()
            return result

        def refresh():
            barrier.wait()
            barrier.wait()
            return True

        with patch.object(source_set, "recheck", checked), ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(try_writer)
            self.withdraw(refresh=refresh)
            pending.result(timeout=5)
        self.assertEqual(locked, [True, True, True])

    def test_exclusive_lock_blocks_other_publishers(self):
        directory = self.root / "unused"
        directory.mkdir()
        fd = os.open(directory, projection.DIRECTORY_FLAGS)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        with (
            (self.public / projection.NAME).open("rb") as stream,
            self.assertRaises(projection.RevocationError),
            projection.project(directory, stream, self.expected.size, self.expected.digest,
                               enabled=True),
        ):
            pass
        self.assertEqual(list(directory.iterdir()), [])
