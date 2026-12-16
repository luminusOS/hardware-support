import hashlib
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

import owner
import projection
import revoke_adapter
from collector import Identity as Account
from session_stopped import Sample, Task
from session_units import SYSTEM_UNITS, USER_UNITS

RUN = "a" * 32
BOOT = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
INVOCATION = "c" * 32
ATTEMPT = "synthetic-stop-1"
DATA = b"hsqs-not-a-filesystem-synthetic"


class StrongLinkTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in ("etc/extensions", "run/extensions", "var/lib/extensions",
                     ".extra/sysext", ".extra/global_sysext", "anchor", "staging"):
            (self.root / name).mkdir(parents=True, exist_ok=True)
        self.public = self.root / "run/extensions"
        self.private = self.root / "anchor"
        self.stage = self.root / "staging/revision.raw"
        self.stage.write_bytes(DATA)
        with self.stage.open("rb") as stream:
            published = projection.project(self.public, stream, len(DATA),
                                           hashlib.sha256(DATA).hexdigest(), enabled=True)
        self.expected = owner.Expectation(RUN, BOOT, "1", published.device, published.inode,
                                          published.size, published.digest)
        self.context = (RUN, BOOT, "1")
        owner.pin(self.public, self.private, published, self.expected, self.context)
        published.close()
        self.stage.unlink()
        self.stage.parent.rmdir()
        self.root_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.addCleanup(os.close, self.root_fd)
        self.events = []
        self.account = Account("b" * 32, 1001, 1001, "/fixture")
        self.stop_context = revoke_adapter.Context(RUN, BOOT, self.account, ATTEMPT, INVOCATION)
        self.system = revoke_adapter.SystemSample(
            self.stop_context, dict.fromkeys(SYSTEM_UNITS, "inactive"), [], ())
        self.session = Sample(
            self.account, BOOT,
            {"uid": 1001, "session": "active", "manager": "active",
             "units": dict.fromkeys(USER_UNITS, "inactive")},
            (b"fixture", 1001, 1, b"user"), [],
            Task("loaded", "inactive", "success", INVOCATION), ())
        self.issued = None
        self.refresh_ok = True
        self.verified = []

    def run_with(self, *, session=None, attempt=ATTEMPT):
        def revoke():
            self.events.append("revoke")
        def stop_system():
            self.events.append("stop-system")
        def stop_session():
            self.events.append("stop-session")
            self.issued = attempt
        def read_context():
            self.events.append("context")
            return self.stop_context
        def read_system():
            self.events.append("system")
            return self.system
        def read_session():
            self.events.append("session")
            return self.session if session is None else session
        def verify_attempt(expected, systems, sessions):
            self.events.append("attempt-proof")
            self.verified.append((expected, systems, sessions))
            return (self.issued == ATTEMPT and expected.attempt == self.issued
                    and expected == self.stop_context
                    and systems == (self.system, self.system)
                    and sessions == (self.session, self.session))
        def refresh():
            self.events.append("refresh")
            self.assertFalse((self.public / projection.NAME).exists())
            names = list(self.public.iterdir())
            self.assertEqual(len(names), 1)
            self.assertTrue(names[0].name.startswith(".snapd-recovery-"))
            self.assertEqual(names[0].read_bytes(), DATA)
            self.assertEqual((self.private / owner.ANCHOR).stat().st_ino, names[0].stat().st_ino)
            return self.refresh_ok
        return owner.withdraw(
            self.public, self.private, self.expected, self.context, root_fd=self.root_fd,
            stop_context=self.stop_context, read_context=read_context, read_system=read_system,
            read_session=read_session, verify_attempt=verify_attempt,
            revoke_authorization=revoke, stop_system=stop_system,
            stop_session=stop_session, refresh=refresh)

    def assert_retained(self):
        public = self.public / projection.NAME
        anchor = self.private / owner.ANCHOR
        self.assertEqual(public.read_bytes(), DATA)
        self.assertEqual((public.stat().st_dev, public.stat().st_ino),
                         (self.expected.device, self.expected.inode))
        self.assertEqual(anchor.stat().st_ino, public.stat().st_ino)
        self.assertEqual(public.stat().st_nlink, 2)
        self.assertNotIn("refresh", self.events)
        self.assertFalse(self.stage.parent.exists())

    def test_pending_and_unknown_session_and_wrong_attempt_retain(self):
        for session, attempt in (
            (replace(self.session, task=Task("loaded", "active", None, INVOCATION)), ATTEMPT),
            (replace(self.session, task=Task("unknown", None, None, None)), ATTEMPT),
            (self.session, "other-attempt"),
        ):
            with self.subTest(task=session.task, attempt=attempt):
                self.events.clear()
                with self.assertRaises(projection.RevocationError):
                    self.run_with(session=session, attempt=attempt)
                self.assert_retained()

    def test_extra_discovery_entry_blocks_before_actions(self):
        for path in (self.root / "var/lib/extensions/luminusos-snapd.raw.v",
                     self.root / "etc/extensions/unrelated"):
            with self.subTest(path=path):
                path.write_bytes(b"unrelated")
                with self.assertRaises(ValueError):
                    self.run_with()
                self.assertEqual(self.events, [])
                self.assert_retained()
                path.unlink()

    def test_simulated_stop_withdraws_before_single_refresh(self):
        result = self.run_with()
        self.assertEqual(self.events, ["revoke", "stop-system", "stop-session", "context",
                                      "system", "system", "session", "session", "context",
                                      "attempt-proof", "context", "refresh"])
        self.assertEqual((self.public / result.recovery_name).read_bytes(), DATA)
        self.assertEqual((self.public / result.recovery_name).stat().st_ino,
                         self.expected.inode)
        self.assertEqual((self.public / result.recovery_name).stat().st_nlink, 1)
        self.assertFalse((self.private / owner.ANCHOR).exists())
        self.assertEqual(len(self.verified), 1)

    def test_refresh_failure_retains_anchor_and_recovery(self):
        self.refresh_ok = False
        with self.assertRaises(projection.RevocationError) as error:
            self.run_with()
        self.assertEqual((self.public / error.exception.recovery_name).read_bytes(), DATA)
        self.assertEqual((self.private / owner.ANCHOR).read_bytes(), DATA)
        self.assertFalse((self.public / projection.NAME).exists())
        self.assertEqual((self.public / error.exception.recovery_name).stat().st_ino,
                         self.expected.inode)
        self.assertEqual((self.private / owner.ANCHOR).stat().st_ino, self.expected.inode)
        self.assertEqual((self.private / owner.ANCHOR).stat().st_nlink, 2)
        self.assertEqual(self.events.count("refresh"), 1)
