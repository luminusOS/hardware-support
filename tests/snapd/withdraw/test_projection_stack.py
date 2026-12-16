import hashlib
import io
import os
import stat
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

import collector
import owner
import projection
import revoke_adapter
import session_stopped
import source_set
from collector import Identity as Account
from session_stopped import Sample, Task
from session_units import SYSTEM_UNITS, USER_UNITS

RUN = "a" * 32
BOOT = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
INVOCATION = "c" * 32
ATTEMPT = "synthetic-stop-1"
DATA = b"hsqs-not-a-filesystem-synthetic"
DIGEST = hashlib.sha256(DATA).hexdigest()
ROOTS = ("etc/extensions", "run/extensions", "var/lib/extensions",
         ".extra/sysext", ".extra/global_sysext")


def make_account():
    return Account("b" * 32, 1001, 1001, "/fixture")


def make_task(**changes):
    return replace(Task("loaded", "inactive", "success", INVOCATION), **changes)


class Harness(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name in (*ROOTS, "anchor"):
            (self.root / name).mkdir(parents=True)
        self.public = self.root / "run/extensions"
        self.private = self.root / "anchor"
        published = projection.project(self.public, io.BytesIO(DATA), len(DATA), DIGEST,
                                       enabled=True)
        self.expected = owner.Expectation(RUN, BOOT, "1", published.device, published.inode,
                                          published.size, published.digest)
        self.context = (RUN, BOOT, "1")
        owner.pin(self.public, self.private, published, self.expected, self.context)
        published.close()
        self.root_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.addCleanup(os.close, self.root_fd)
        self.pinned_fd = os.open(self.public / projection.NAME, os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, self.pinned_fd)
        self.addCleanup(revoke_adapter._RECEIPTS.clear)
        self.events = []
        self.account = make_account()
        self.stop_context = revoke_adapter.Context(RUN, BOOT, self.account, ATTEMPT, INVOCATION)
        self.system = revoke_adapter.SystemSample(
            self.stop_context, dict.fromkeys(SYSTEM_UNITS, "inactive"), [], ())
        self.session = Sample(
            self.account, BOOT,
            {"uid": 1001, "session": "active", "manager": "active",
             "units": dict.fromkeys(USER_UNITS, "inactive")},
            (b"fixture", 1001, 1, b"user"), [], make_task(), ())
        self.issued = None
        self.refresh_result = True
        self.verify_calls = []

    def hooks(self):
        def revoke():
            self.events.append("revoke")

        def stop_system():
            self.events.append("stop-system")

        def stop_session():
            self.events.append("stop-session")
            self.issued = ATTEMPT

        def read_context():
            self.events.append("context")
            return self.stop_context

        def read_system():
            self.events.append("system")
            return self.system

        def read_session():
            self.events.append("session")
            return self.session

        def verify_attempt(expected, systems, sessions):
            self.events.append("attempt-proof")
            self.verify_calls.append((expected, systems, sessions))
            return (self.issued == ATTEMPT and expected == self.stop_context
                    and systems == (self.system, self.system)
                    and sessions == (self.session, self.session))

        def refresh():
            self.events.append("refresh")
            return self.refresh_result

        return {
            "revoke_authorization": revoke, "stop_system": stop_system,
            "stop_session": stop_session, "read_context": read_context,
            "read_system": read_system, "read_session": read_session,
            "verify_attempt": verify_attempt, "refresh": refresh,
        }

    def withdraw(self, *, stop_context=None, **overrides):
        hooks = self.hooks()
        hooks.update(overrides)
        return owner.withdraw(
            self.public, self.private, self.expected, self.context, root_fd=self.root_fd,
            stop_context=stop_context or self.stop_context, **hooks)

    def assert_retained(self):
        public = self.public / projection.NAME
        anchor = self.private / owner.ANCHOR
        self.assertEqual(public.read_bytes(), DATA)
        self.assertEqual((public.stat().st_dev, public.stat().st_ino),
                         (self.expected.device, self.expected.inode))
        self.assertEqual(anchor.stat().st_ino, public.stat().st_ino)
        self.assertEqual(public.stat().st_nlink, 2)
        self.assertEqual([entry.name for entry in self.public.iterdir()], [projection.NAME])
        self.assertNotIn("refresh", self.events)
        self.assertLessEqual(self.events.count("revoke"), 1)

    def assert_refused(self, **kwargs):
        with self.assertRaises(projection.RevocationError):
            self.withdraw(**kwargs)
        self.assert_retained()


class AbsentTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)

    def test_distinguishes_every_object_type(self):
        (self.root / "file").write_bytes(b"x")
        (self.root / "directory").mkdir()
        (self.root / "dangling").symlink_to("missing-target")
        (self.root / "live").symlink_to("file")
        self.assertTrue(source_set._absent(self.fd, "missing"))
        for name in ("file", "directory", "dangling", "live"):
            with self.subTest(name=name):
                self.assertFalse(source_set._absent(self.fd, name))

    def test_unrelated_errors_are_not_masked(self):
        with self.assertRaises(OSError):
            source_set._absent(-1, "anything")


class SourceSetTests(Harness):
    def test_accepts_only_the_pinned_projection(self):
        self.assertEqual(source_set.inspect(self.root_fd, self.pinned_fd),
                         ("run/extensions/luminusos-snapd.raw",))

    def test_refuses_foreign_entry_in_every_root(self):
        for root in ROOTS:
            path = self.root / root / "unrelated"
            with self.subTest(root=root):
                path.write_bytes(b"x")
                with self.assertRaises(ValueError):
                    source_set.inspect(self.root_fd, self.pinned_fd)
                path.unlink()
        source_set.inspect(self.root_fd, self.pinned_fd)

    def test_refuses_concurrent_versioned_directories(self):
        for root in ROOTS:
            for name in ("luminusos-snapd.raw.v", "other.raw.v"):
                path = self.root / root / name
                with self.subTest(root=root, name=name):
                    path.mkdir()
                    with self.assertRaisesRegex(ValueError, "versioned"):
                        source_set.inspect(self.root_fd, self.pinned_fd)
                    path.rmdir()

    def test_refuses_projection_that_is_not_the_pinned_object(self):
        path = self.public / projection.NAME
        path.unlink()
        path.write_bytes(DATA)
        with self.assertRaisesRegex(ValueError, "not the pinned"):
            source_set.inspect(self.root_fd, self.pinned_fd)

    def test_refuses_symlinked_projection(self):
        path = self.public / projection.NAME
        path.unlink()
        path.symlink_to(self.private / owner.ANCHOR)
        with self.assertRaises(ValueError):
            source_set.inspect(self.root_fd, self.pinned_fd)

    def test_refuses_absent_projection_and_absent_public_root(self):
        (self.public / projection.NAME).unlink()
        with self.assertRaisesRegex(ValueError, "absent"):
            source_set.inspect(self.root_fd, self.pinned_fd)
        self.public.rmdir()
        with self.assertRaisesRegex(ValueError, "absent"):
            source_set.inspect(self.root_fd, self.pinned_fd)

    def test_refuses_roots_that_are_not_plain_directories(self):
        victim = self.root / "var/lib/extensions"
        victim.rmdir()
        for label, build in (
            ("symlink to directory", lambda: victim.symlink_to(self.private)),
            ("dangling symlink", lambda: victim.symlink_to("nowhere")),
            ("regular file", lambda: victim.write_bytes(b"x")),
        ):
            with self.subTest(label):
                build()
                with self.assertRaisesRegex(ValueError, "plain directory"):
                    source_set.inspect(self.root_fd, self.pinned_fd)
                victim.unlink()

    def test_refuses_symlinked_intermediate_component(self):
        (self.root / ".extra/global_sysext").rmdir()
        (self.root / ".extra/sysext").rmdir()
        (self.root / ".extra").rmdir()
        (self.root / "elsewhere").mkdir()
        (self.root / ".extra").symlink_to("elsewhere")
        with self.assertRaisesRegex(ValueError, "plain directory"):
            source_set.inspect(self.root_fd, self.pinned_fd)

    def test_accepts_absent_optional_roots(self):
        for name in (".extra/global_sysext", ".extra/sysext", ".extra", "etc/extensions"):
            (self.root / name).rmdir()
        self.assertEqual(len(source_set.inspect(self.root_fd, self.pinned_fd)), 1)


class ProjectionTests(Harness):
    def test_project_result_is_single_read_only_regular_file(self):
        (self.public / projection.NAME).unlink()
        (self.private / owner.ANCHOR).unlink()
        with projection.project(self.public, io.BytesIO(DATA), len(DATA), DIGEST,
                                enabled=True) as identity:
            info = os.fstat(identity.fd)
            self.assertTrue(stat.S_ISREG(info.st_mode))
            self.assertEqual(info.st_nlink, 1)
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o444)
            self.assertEqual((identity.device, identity.inode), (info.st_dev, info.st_ino))
            self.assertEqual((identity.size, identity.digest), (len(DATA), DIGEST))
        self.assertEqual(identity.fd, -1)
        self.assertEqual([entry.name for entry in self.public.iterdir()], [projection.NAME])

    def test_identity_close_is_idempotent(self):
        identity = projection.project(self.root / "anchor", io.BytesIO(DATA), len(DATA), DIGEST,
                                      enabled=True)
        identity.close()
        identity.close()
        self.assertEqual(identity.fd, -1)

    def test_refuses_unsafe_inputs_without_leftovers(self):
        (self.public / projection.NAME).unlink()
        (self.private / owner.ANCHOR).unlink()
        wrong = hashlib.sha256(b"other").hexdigest()
        cases = (
            ("disabled", io.BytesIO(DATA), len(DATA), DIGEST, False),
            ("truthy flag", io.BytesIO(DATA), len(DATA), DIGEST, 1),
            ("short stream", io.BytesIO(DATA[:-1]), len(DATA), DIGEST, True),
            ("long stream", io.BytesIO(DATA + b"x"), len(DATA), DIGEST, True),
            ("wrong digest", io.BytesIO(DATA), len(DATA), wrong, True),
            ("tiny size", io.BytesIO(b"abc"), 3, hashlib.sha256(b"abc").hexdigest(), True),
            ("bad digest text", io.BytesIO(DATA), len(DATA), DIGEST.upper(), True),
        )
        for label, stream, size, digest, enabled in cases:
            with self.subTest(label):
                with self.assertRaises(ValueError):
                    projection.project(self.public, stream, size, digest, enabled=enabled)
                self.assertEqual(list(self.public.iterdir()), [])

    def test_refuses_existing_public_name_and_keeps_it(self):
        with self.assertRaises(FileExistsError):
            projection.project(self.public, io.BytesIO(DATA), len(DATA), DIGEST, enabled=True)
        self.assertEqual([entry.name for entry in self.public.iterdir()], [projection.NAME])
        self.assertEqual((self.public / projection.NAME).read_bytes(), DATA)

    def test_refuses_symlinked_public_directory(self):
        link = self.root / "link"
        link.symlink_to(self.public)
        with self.assertRaises(OSError):
            projection.project(link, io.BytesIO(DATA), len(DATA), DIGEST, enabled=True)

    def test_withdraw_refuses_replaced_public_name(self):
        identity = projection.Identity(
            os.open(self.public / projection.NAME, os.O_RDONLY), self.expected.device,
            self.expected.inode, self.expected.size, self.expected.digest)
        self.addCleanup(identity.close)
        (self.public / projection.NAME).unlink()
        (self.public / projection.NAME).write_bytes(DATA)
        refreshed = []
        with self.assertRaises(projection.RevocationError) as error:
            projection.withdraw(self.public, identity, lambda: refreshed.append(1) or True)
        self.assertIsNone(error.exception.recovery_name)
        self.assertEqual(refreshed, [])
        self.assertEqual([entry.name for entry in self.public.iterdir()], [projection.NAME])

    def test_withdrawal_cannot_be_forged_with_a_foreign_name(self):
        for name in ("luminusos-snapd.raw", ".snapd-recovery-/x", 3):
            with self.subTest(name=name), self.assertRaises(ValueError):
                projection.Withdrawal(name)


class WithdrawalTests(Harness):
    def test_happy_path_orders_revocation_stop_proof_withdrawal_refresh(self):
        result = self.withdraw()
        self.assertEqual(self.events, [
            "revoke", "stop-system", "stop-session", "context", "system", "system",
            "session", "session", "context", "attempt-proof", "context", "refresh"])
        self.assertIs(type(result), projection.Withdrawal)
        recovered = self.public / result.recovery_name
        self.assertEqual(recovered.read_bytes(), DATA)
        self.assertEqual(recovered.stat().st_nlink, 1)
        self.assertEqual(recovered.stat().st_ino, self.expected.inode)
        self.assertFalse((self.public / projection.NAME).exists())
        self.assertFalse((self.private / owner.ANCHOR).exists())
        self.assertEqual(len(self.verify_calls), 1)

    def test_verify_attempt_receives_two_samples_of_each_kind(self):
        self.withdraw()
        expected, systems, sessions = self.verify_calls[0]
        self.assertIs(expected, self.stop_context)
        self.assertEqual((systems, sessions), ((self.system,) * 2, (self.session,) * 2))
        self.assertIs(type(systems), tuple)
        self.assertIs(type(sessions), tuple)

    def test_verify_attempt_must_return_exactly_true(self):
        revocations = []
        for value in (False, None, 1, "yes", object()):
            with self.subTest(value=value):
                self.events.clear()
                self.assert_refused(verify_attempt=lambda *args, result=value: result)
                revocations.append(self.events.count("revoke"))
        self.assertEqual(sum(revocations), 1)

    def test_verify_attempt_exception_retains(self):
        def verify(expected, systems, sessions):
            raise RuntimeError("proof source unavailable")
        self.assert_refused(verify_attempt=verify)

    def test_wrong_attempt_retains(self):
        def stop_session():
            self.events.append("stop-session")
            self.issued = "other-attempt"
        self.assert_refused(stop_session=stop_session)

    def test_never_stopped_session_retains(self):
        self.assert_refused(stop_session=lambda: self.events.append("stop-session"))

    def test_extra_extension_blocks_before_any_action(self):
        for path in (self.root / "var/lib/extensions/luminusos-snapd.raw.v",
                     self.root / "etc/extensions/unrelated",
                     self.public / ".snapd-recovery-stale"):
            with self.subTest(path=path):
                path.write_bytes(b"unrelated")
                with self.assertRaises(ValueError):
                    self.withdraw()
                self.assertEqual(self.events, [])
                path.unlink()
                self.assert_retained()

    def test_ownership_and_stop_contexts_must_agree(self):
        other = revoke_adapter.Context("d" * 32, BOOT, self.account, ATTEMPT, INVOCATION)
        with self.assertRaises(ValueError):
            self.withdraw(stop_context=other)
        self.assertEqual(self.events, [])
        with self.assertRaises(ValueError):
            self.withdraw(stop_context=object())
        self.assertEqual(self.events, [])

    def test_authorization_failure_stops_nothing_and_retains(self):
        def revoke():
            self.events.append("revoke")
            raise RuntimeError("authorization store unavailable")
        self.assert_refused(revoke_authorization=revoke)
        self.assertEqual(self.events, ["revoke"])

    def test_stop_failure_attempts_both_stops_and_retains(self):
        def stop_system():
            self.events.append("stop-system")
            raise RuntimeError("systemctl failed")
        with self.assertRaises(projection.RevocationError) as error:
            self.withdraw(stop_system=stop_system)
        self.assertIn("stop-session", self.events)
        self.assertIsInstance(error.exception.__cause__, RuntimeError)
        self.assertEqual(len(error.exception.__notes__), 1)
        self.assertNotIn("system", self.events)
        self.assert_retained()

    def test_each_stop_failing_is_reported(self):
        def failing(name):
            def action():
                self.events.append(name)
                raise RuntimeError(name)
            return action
        with self.assertRaises(projection.RevocationError) as error:
            self.withdraw(stop_system=failing("stop-system"),
                          stop_session=failing("stop-session"))
        self.assertEqual(len(error.exception.__notes__), 2)
        self.assert_retained()

    def test_system_units_processes_and_residue_must_be_clear(self):
        base = self.system
        broken = (
            replace(base, units={**base.units, SYSTEM_UNITS[0]: "active"}),
            replace(base, units={SYSTEM_UNITS[0]: "inactive"}),
            replace(base, units={**base.units, "extra.service": "inactive"}),
            replace(base, processes=[123]),
            replace(base, residue=("socket",)),
            replace(base, context=revoke_adapter.Context(
                RUN, BOOT, self.account, ATTEMPT, "d" * 32)),
        )
        for index, sample in enumerate(broken):
            with self.subTest(index=index):
                self.events.clear()
                self.assert_refused(read_system=lambda sample=sample: sample)

    def test_second_system_sample_must_match_the_first(self):
        samples = iter((self.system, replace(self.system, processes=[9])))
        self.assert_refused(read_system=lambda: next(samples))

    def test_second_session_sample_must_match_the_first(self):
        samples = iter((self.session, replace(self.session, processes=[9])))
        self.assert_refused(read_session=lambda: next(samples))

    def test_session_task_must_be_a_completed_stop(self):
        for task in (
            make_task(active="active", result=None),
            make_task(load="unknown", active=None, result=None, invocation=None),
            make_task(result="failed"),
            make_task(result=None),
            make_task(invocation="0" * 32),
            make_task(invocation=None),
            make_task(invocation="d" * 32),
            make_task(invocation="c" * 31),
            make_task(invocation=("c" * 32).upper()),
        ):
            with self.subTest(task=task):
                self.events.clear()
                self.assert_refused(read_session=lambda task=task: replace(
                    self.session, task=task))

    def test_session_sample_must_belong_to_account_and_boot(self):
        other_account = Account("e" * 32, 1002, 1002, "/fixture")
        for sample in (
            replace(self.session, account=other_account),
            replace(self.session, boot="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
            replace(self.session, state={**self.session.state, "uid": 1002}),
            replace(self.session, observation=(b"fixture", 1002, 1, b"user")),
            replace(self.session, observation=(b"fixture", 1001, 0, b"user")),
            replace(self.session, state={**self.session.state, "units": {
                USER_UNITS[0]: "active", USER_UNITS[1]: "inactive"}}),
            replace(self.session, processes=[42]),
            replace(self.session, residue=(b"leader",)),
        ):
            with self.subTest(sample=sample):
                self.events.clear()
                self.assert_refused(read_session=lambda sample=sample: sample)

    def test_context_drift_at_each_read_retains(self):
        drifted = revoke_adapter.Context(RUN, BOOT, self.account, "drifted", INVOCATION)
        for drift_at in (1, 2, 3):
            with self.subTest(drift_at=drift_at):
                self.events.clear()
                calls = []

                def read_context(drift_at=drift_at, calls=calls):
                    self.events.append("context")
                    calls.append(1)
                    return drifted if len(calls) == drift_at else self.stop_context
                self.assert_refused(read_context=read_context)
                self.assertEqual(self.events.count("context"), drift_at)
                self.assertEqual(self.events.count("attempt-proof"), 1 if drift_at == 3 else 0)

    def test_context_read_must_return_a_context(self):
        self.assert_refused(read_context=lambda: None)

    def test_refresh_failure_keeps_anchor_and_recovery_and_refreshes_once(self):
        for result in (False, None, 1, "ok"):
            with self.subTest(result=result):
                self.setUp()
                self.refresh_result = result
                with self.assertRaises(projection.RevocationError) as error:
                    self.withdraw()
                self.assertEqual(self.events.count("refresh"), 1)
                recovered = self.public / error.exception.recovery_name
                self.assertEqual(recovered.read_bytes(), DATA)
                self.assertEqual(recovered.stat().st_nlink, 2)
                self.assertEqual((self.private / owner.ANCHOR).stat().st_ino,
                                 self.expected.inode)
                self.assertFalse((self.public / projection.NAME).exists())

    def test_refresh_exception_keeps_anchor_and_recovery(self):
        def refresh():
            self.events.append("refresh")
            raise RuntimeError("daemon reload failed")
        with self.assertRaises(projection.RevocationError) as error:
            self.withdraw(refresh=refresh)
        self.assertEqual(self.events.count("refresh"), 1)
        self.assertEqual((self.public / error.exception.recovery_name).read_bytes(), DATA)
        self.assertEqual((self.private / owner.ANCHOR).read_bytes(), DATA)

    def test_second_withdrawal_after_success_is_refused_without_revoking(self):
        self.withdraw()
        self.events.clear()
        with self.assertRaises(FileNotFoundError):
            self.withdraw()
        self.assertEqual(self.events, [])

    def test_second_withdrawal_after_refresh_failure_does_not_revoke_again(self):
        self.refresh_result = False
        with self.assertRaises(projection.RevocationError):
            self.withdraw()
        self.assertEqual(self.events.count("revoke"), 1)
        with self.assertRaises(FileNotFoundError):
            self.withdraw()
        self.assertEqual(self.events.count("revoke"), 1)
        self.assertEqual(self.events.count("refresh"), 1)

    def test_revocation_runs_exactly_once_per_attempt(self):
        self.withdraw()
        self.assertEqual(self.events.count("revoke"), 1)
        self.assertEqual(self.events.count("stop-system"), 1)
        self.assertEqual(self.events.count("stop-session"), 1)


class OwnerTests(Harness):
    def test_open_pinned_yields_rewound_identity_and_closes_it(self):
        with owner.open_pinned(self.public, self.private, self.expected, self.context) as identity:
            self.assertEqual(os.lseek(identity.fd, 0, os.SEEK_CUR), 0)
            self.assertEqual(os.pread(identity.fd, 4, 0), b"hsqs")
            fd = identity.fd
        self.assertEqual(identity.fd, -1)
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_open_pinned_refuses_a_different_expectation(self):
        for change in ({"digest": "0" * 64}, {"inode": self.expected.inode + 1},
                       {"size": self.expected.size + 1}):
            with (self.subTest(change=change), self.assertRaises(ValueError),
                  owner.open_pinned(self.public, self.private,
                                    replace(self.expected, **change), self.context)):
                self.fail("must not open")

    def test_open_pinned_refuses_missing_anchor(self):
        (self.private / owner.ANCHOR).unlink()
        with (self.assertRaises(OSError),
              owner.open_pinned(self.public, self.private, self.expected, self.context)):
            self.fail("must not open")

    def test_expectation_and_context_are_validated_independently(self):
        for expected, context in (
            (self.expected, (RUN, BOOT, "2")),
            (self.expected, (RUN, BOOT)),
            (replace(self.expected, size=3), self.context),
            (replace(self.expected, digest="A" * 64), self.context),
            (replace(self.expected, inode=0), self.context),
            (object(), self.context),
        ):
            with (self.subTest(expected=expected, context=context),
                  self.assertRaises(ValueError),
                  owner.open_pinned(self.public, self.private, expected, context)):
                self.fail("must not open")


def _write(path):
    path.write_bytes(b"x")
    return path


def _mkdir(path):
    path.mkdir()
    return path


MUTATIONS = {
    "foreign-in-etc": lambda root: _write(root / "etc/extensions/foreign.raw"),
    "versioned-in-var": lambda root: _mkdir(root / "var/lib/extensions/luminusos-snapd.raw.v"),
    "foreign-in-public": lambda root: _write(root / "run/extensions/foreign.raw"),
}

MUTATION_POINTS = (
    ("revoke_authorization", 1), ("stop_system", 1), ("stop_session", 1),
    ("read_context", 1), ("read_context", 2), ("read_context", 3),
    ("read_system", 2), ("read_session", 2), ("verify_attempt", 1),
)


class SourceBindingTests(Harness):
    def make_identity(self):
        identity = projection.Identity(
            os.open(self.public / projection.NAME, os.O_RDONLY | os.O_CLOEXEC),
            self.expected.device, self.expected.inode, self.expected.size,
            self.expected.digest)
        self.addCleanup(identity.close)
        return identity

    def assert_projection_retained(self):
        public = self.public / projection.NAME
        self.assertEqual(public.stat().st_ino, self.expected.inode)
        self.assertEqual(public.stat().st_nlink, 2)
        self.assertEqual((self.private / owner.ANCHOR).stat().st_ino, self.expected.inode)
        self.assertNotIn("refresh", self.events)
        self.assertLessEqual(self.events.count("revoke"), 1)

    def test_identity_never_inspected_is_refused_before_any_action(self):
        identity = self.make_identity()
        with self.assertRaisesRegex(ValueError, "inspected"):
            revoke_adapter.revoke(self.public, identity, self.stop_context, **self.hooks())
        self.assertEqual(self.events, [])
        self.assert_retained()

    def test_public_directory_must_be_the_inspected_run_extensions(self):
        identity = self.make_identity()
        source_set.inspect(self.root_fd, identity.fd)
        alternative = self.root / "alternative"
        alternative.mkdir()
        os.link(self.public / projection.NAME, alternative / projection.NAME)
        _write(alternative / "foreign.raw")
        with self.assertRaisesRegex(ValueError, "public directory"):
            revoke_adapter.revoke(alternative, identity, self.stop_context, **self.hooks())
        self.assertEqual(self.events, [])
        self.assertEqual(sorted(entry.name for entry in alternative.iterdir()),
                         ["foreign.raw", projection.NAME])
        self.assertEqual([entry.name for entry in self.public.iterdir()], [projection.NAME])

    def test_inspected_binding_is_per_descriptor(self):
        first = self.make_identity()
        second = self.make_identity()
        source_set.inspect(self.root_fd, first.fd)
        with self.assertRaisesRegex(ValueError, "inspected"):
            revoke_adapter.revoke(self.public, second, self.stop_context, **self.hooks())
        self.assertEqual(self.events, [])

    def test_mutation_during_any_callback_blocks_withdrawal(self):
        for point, nth in MUTATION_POINTS:
            for label, mutate in MUTATIONS.items():
                with self.subTest(point=point, nth=nth, mutation=label):
                    self.setUp()
                    hooks = self.hooks()
                    original = hooks[point]
                    calls = []

                    def wrapped(*args, original=original, calls=calls, mutate=mutate, nth=nth):
                        result = original(*args)
                        calls.append(1)
                        if len(calls) == nth:
                            mutate(self.root)
                        return result
                    hooks[point] = wrapped
                    with self.assertRaises(projection.RevocationError) as error:
                        owner.withdraw(
                            self.public, self.private, self.expected, self.context,
                            root_fd=self.root_fd, stop_context=self.stop_context, **hooks)
                    self.assertIsNone(error.exception.recovery_name)
                    self.assert_projection_retained()

    def test_source_set_is_inspected_before_action_withdrawal_and_refresh(self):
        real = source_set.recheck
        calls = []

        def recorder(public, fd, name=projection.NAME):
            calls.append(name)
            return real(public, fd, name)
        with mock.patch.object(source_set, "recheck", recorder):
            result = self.withdraw()
        self.assertEqual(calls, [projection.NAME, projection.NAME, result.recovery_name])

    def test_mutation_just_before_withdrawal_retains_projection(self):
        real = source_set.recheck
        calls = []

        def mutating(public, fd, name=projection.NAME):
            calls.append(name)
            if len(calls) == 2:
                _write(self.root / "etc/extensions/late.raw")
            return real(public, fd, name)
        with (mock.patch.object(source_set, "recheck", mutating),
              self.assertRaises(projection.RevocationError) as error):
            self.withdraw()
        self.assertIsNone(error.exception.recovery_name)
        self.assertEqual(len(calls), 2)
        self.assert_retained()

    def test_mutation_just_before_refresh_blocks_refresh_and_keeps_recovery(self):
        real = source_set.recheck
        calls = []

        def mutating(public, fd, name=projection.NAME):
            calls.append(name)
            if len(calls) == 3:
                _write(self.root / "etc/extensions/late.raw")
            return real(public, fd, name)
        with (mock.patch.object(source_set, "recheck", mutating),
              self.assertRaises(projection.RevocationError) as error):
            self.withdraw()
        recovery = error.exception.recovery_name
        self.assertIsNotNone(recovery)
        self.assertNotIn("refresh", self.events)
        self.assertEqual((self.public / recovery).read_bytes(), DATA)
        self.assertEqual((self.public / recovery).stat().st_nlink, 2)
        self.assertEqual((self.private / owner.ANCHOR).stat().st_ino, self.expected.inode)
        self.assertFalse((self.public / projection.NAME).exists())

    def test_foreign_entry_appearing_beside_recovery_blocks_refresh(self):
        real = source_set.recheck
        calls = []

        def mutating(public, fd, name=projection.NAME):
            calls.append(name)
            if len(calls) == 3:
                _write(self.public / "foreign.raw")
            return real(public, fd, name)
        with (mock.patch.object(source_set, "recheck", mutating),
              self.assertRaises(projection.RevocationError) as error):
            self.withdraw()
        self.assertNotIn("refresh", self.events)
        self.assertIsNotNone(error.exception.recovery_name)

    def test_closed_and_reused_root_descriptor_is_refused(self):
        identity = self.make_identity()
        rootdup = os.dup(self.root_fd)
        source_set.inspect(rootdup, identity.fd)
        os.close(rootdup)
        reused = os.open(self.private, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.addCleanup(os.close, reused)
        self.assertEqual(reused, rootdup)
        with self.assertRaisesRegex(ValueError, "inspection root changed"):
            source_set.recheck(self.public, identity.fd)

    def test_swapped_run_extensions_directory_is_refused(self):
        identity = self.make_identity()
        source_set.inspect(self.root_fd, identity.fd)
        hooks = self.hooks()

        def stop_session():
            self.events.append("stop-session")
            self.issued = ATTEMPT
            (self.public / projection.NAME).rename(self.root / "moved.raw")
            self.public.rename(self.root / "run/extensions-old")
            (self.root / "run/extensions").mkdir()
            os.link(self.root / "moved.raw", self.root / "run/extensions" / projection.NAME)
        hooks["stop_session"] = stop_session
        with self.assertRaises(projection.RevocationError):
            revoke_adapter.revoke(self.public, identity, self.stop_context, **hooks)
        self.assertNotIn("refresh", self.events)


class RetryTests(Harness):
    def failing_action(self, name):
        def action():
            self.events.append(name)
            raise RuntimeError(name)
        return action

    def assert_retry_succeeds_without_second_revocation(self, **failing):
        with self.assertRaises(projection.RevocationError):
            self.withdraw(**failing)
        self.assert_retained()
        self.assertEqual(self.events.count("revoke"), 1)
        result = self.withdraw()
        self.assertIs(type(result), projection.Withdrawal)
        self.assertEqual(self.events.count("revoke"), 1)
        self.assertEqual(self.events.count("refresh"), 1)
        self.assertEqual(revoke_adapter._RECEIPTS, {})

    def test_retry_after_system_stop_failure_does_not_revoke_again(self):
        self.assert_retry_succeeds_without_second_revocation(
            stop_system=self.failing_action("stop-system"))

    def test_retry_after_session_stop_failure_does_not_revoke_again(self):
        self.assert_retry_succeeds_without_second_revocation(
            stop_session=self.failing_action("stop-session"))

    def test_retry_after_unproven_attempt_does_not_revoke_again(self):
        self.assert_retry_succeeds_without_second_revocation(
            verify_attempt=lambda *args: False)

    def test_retry_after_verify_exception_does_not_revoke_again(self):
        def verify(*args):
            raise RuntimeError("proof source unavailable")
        self.assert_retry_succeeds_without_second_revocation(verify_attempt=verify)

    def test_retry_after_context_drift_does_not_revoke_again(self):
        drifted = revoke_adapter.Context(RUN, BOOT, self.account, "drifted", INVOCATION)
        self.assert_retry_succeeds_without_second_revocation(read_context=lambda: drifted)

    def test_retry_with_a_new_attempt_still_does_not_revoke_again(self):
        with self.assertRaises(projection.RevocationError):
            self.withdraw(stop_system=self.failing_action("stop-system"))
        self.stop_context = revoke_adapter.Context(
            RUN, BOOT, self.account, "synthetic-stop-2", INVOCATION)
        self.system = replace(self.system, context=self.stop_context)
        self.withdraw()
        self.assertEqual(self.events.count("revoke"), 1)

    def test_failed_authorization_is_retried_because_it_never_succeeded(self):
        def revoke():
            self.events.append("revoke")
            raise RuntimeError("authorization store unavailable")
        with self.assertRaises(projection.RevocationError):
            self.withdraw(revoke_authorization=revoke)
        self.assertEqual(revoke_adapter._RECEIPTS, {})
        self.withdraw()
        self.assertEqual(self.events.count("revoke"), 2)

    def test_reentrant_revocation_is_refused_while_in_flight(self):
        inner = []

        def revoke():
            self.events.append("revoke")
            try:
                self.withdraw()
            except projection.RevocationError as error:
                inner.append(error)
        self.withdraw(revoke_authorization=revoke)
        self.assertEqual(len(inner), 1)
        self.assertIs(type(inner[0]), projection.RevocationError)
        self.assertEqual(self.events.count("revoke"), 1)

    def test_receipt_is_dropped_once_the_name_is_withdrawn(self):
        self.refresh_result = False
        with self.assertRaises(projection.RevocationError):
            self.withdraw()
        self.assertEqual(revoke_adapter._RECEIPTS, {})


class SessionAndCollectorTests(unittest.TestCase):
    def test_account_identity_rejects_malformed_fields(self):
        for args in (("b" * 31, 1, 1, "/h"), ("0" * 32, 1, 1, "/h"), ("B" * 32, 1, 1, "/h"),
                     ("b" * 32, 0, 1, "/h"), ("b" * 32, 1, True, "/h"),
                     ("b" * 32, 1, 1, "relative"), ("b" * 32, 1, 1, "/h\0")):
            with self.subTest(args=args), self.assertRaises(ValueError):
                Account(*args)

    def test_stop_context_rejects_null_and_malformed_fields(self):
        account = make_account()
        for args in ((RUN, BOOT, account, ATTEMPT, "0" * 32),
                     (RUN, BOOT, account, ATTEMPT, "c" * 31),
                     (RUN, BOOT, account, ATTEMPT, None),
                     ("0" * 32, BOOT, account, ATTEMPT, INVOCATION),
                     (RUN, "not-a-boot", account, ATTEMPT, INVOCATION),
                     (RUN, BOOT, None, ATTEMPT, INVOCATION),
                     (RUN, BOOT, account, "", INVOCATION),
                     (RUN, BOOT, account, "has space", INVOCATION)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                revoke_adapter.Context(*args)

    def test_collect_reads_system_twice_then_session_twice(self):
        order = []

        def read(name):
            def inner():
                order.append(name)
                return name
            return inner
        systems, sessions = collector.collect(read("system"), read("session"))
        self.assertEqual(order, ["system", "system", "session", "session"])
        self.assertEqual((systems, sessions), (("system",) * 2, ("session",) * 2))

    def test_collect_refuses_divergent_samples(self):
        counter = iter(range(10))
        with self.assertRaises(collector.IncoherentSamples):
            collector.collect(lambda: next(counter), lambda: "same")
        counter = iter(range(10))
        with self.assertRaises(collector.IncoherentSamples):
            collector.collect(lambda: "same", lambda: next(counter))

    def test_collect_snapshots_each_system_read_before_the_next(self):
        shared = {"state": None}
        reads = []

        def read_system():
            reads.append(1)
            shared["state"] = "dirty" if len(reads) == 1 else "clean"
            return shared
        with self.assertRaises(collector.IncoherentSamples):
            collector.collect(read_system, lambda: "same")

    def test_collect_snapshots_each_session_read_before_the_next(self):
        shared = []
        reads = []

        def read_session():
            reads.append(1)
            shared[:] = ["leader"] if len(reads) == 1 else []
            return shared
        with self.assertRaises(collector.IncoherentSamples):
            collector.collect(lambda: "same", read_session)

    def test_collect_returns_snapshots_independent_of_the_readers_objects(self):
        shared_system = {"state": "stable"}
        shared_session = ["leader-absent"]
        systems, sessions = collector.collect(lambda: shared_system, lambda: shared_session)
        shared_system["state"] = "later"
        shared_session.append("later")
        self.assertEqual(systems, ({"state": "stable"},) * 2)
        self.assertEqual(sessions, (["leader-absent"],) * 2)
        for snapshot, original in ((systems, shared_system), (sessions, shared_session)):
            self.assertIsNot(snapshot[0], original)
            self.assertIsNot(snapshot[1], original)
            self.assertIsNot(snapshot[0], snapshot[1])

    def test_session_and_manager_states_are_closed_sets(self):
        account = make_account()

        def sample(**changes):
            state = {"uid": 1001, "session": "active", "manager": "active",
                     "units": dict.fromkeys(USER_UNITS, "inactive"), **changes}
            return Sample(account, BOOT, state, (b"fixture", 1001, 1, b"user"), [],
                          make_task(), ())
        for key, accepted in (("session", ("active", "online")), ("manager", ("active",))):
            for value in accepted:
                with self.subTest(key=key, accepted=value):
                    session_stopped.require_stopped(sample(**{key: value}), account, BOOT,
                                                    INVOCATION)
            rejected = ("", "bogus", "ACTIVE", " active", "closing", "inactive", "failed",
                        "offline", "deactivating", "unknown", None, 1, b"active", ["active"])
            for value in rejected:
                with self.subTest(key=key, rejected=value), self.assertRaises(ValueError):
                    session_stopped.require_stopped(sample(**{key: value}), account, BOOT,
                                                    INVOCATION)


    def test_require_stopped_accepts_the_canonical_sample(self):
        account = make_account()
        sample = Sample(account, BOOT,
                        {"uid": 1001, "session": "online", "manager": "active",
                         "units": dict.fromkeys(USER_UNITS, "inactive")},
                        (b"fixture", 1001, 7, b"user"), [], make_task(), ())
        session_stopped.require_stopped(sample, account, BOOT, INVOCATION)
        with self.assertRaises(ValueError):
            session_stopped.require_stopped(sample, account, BOOT, "d" * 32)
        with self.assertRaises(ValueError):
            session_stopped.require_stopped(object(), account, BOOT, INVOCATION)


if __name__ == "__main__":
    unittest.main()
