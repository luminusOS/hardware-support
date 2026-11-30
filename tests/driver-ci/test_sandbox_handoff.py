import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, call

from sandbox_handoff import MAX_BYTES, RESULT, collect, confirm_teardown


class SandboxHandoffTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.output = self.directory / RESULT
        self.upload = Mock()
        self.container = "a" * 64

    def handoff(self, *replies):
        engine = Mock(side_effect=replies)
        collect(
            self.directory,
            lambda: confirm_teardown(engine, self.container),
            self.upload,
        )

    def test_fixed_regular_file_uploads_once_after_removal_and_absence(self):
        payload = b"x" * MAX_BYTES
        replies = {"wait": "0", "rm": self.container, "ps": ""}

        def reply(operation, *_args):
            if operation == "ps":
                self.output.write_bytes(payload)
            return replies[operation]

        events = Mock(side_effect=reply)
        collect(
            self.directory,
            lambda: confirm_teardown(events, self.container),
            events.upload,
        )
        self.assertEqual(
            events.mock_calls,
            [
                call("wait", self.container),
                call("rm", self.container),
                call("ps", "-aq", "--no-trunc", "--filter", f"id={self.container}"),
                call.upload(payload),
            ],
        )

    def test_uncertain_teardown_never_uploads(self):
        self.output.write_bytes(b"valid bytes")
        for replies in (
            ("1",),
            ("0", ""),
            ("0", self.container, self.container),
            ("0", self.container, TimeoutError()),
        ):
            with self.subTest(replies=replies), self.assertRaises(
                (ValueError, TimeoutError)
            ):
                self.handoff(*replies)
        self.upload.assert_not_called()

    def test_fifo_never_uploads(self):
        os.mkfifo(self.output)
        self.reject_output()

    def test_symlink_never_uploads(self):
        target = self.directory / "target"
        target.write_bytes(b"inert fixture")
        self.output.symlink_to(target)
        self.reject_output()

    def test_hardlink_never_uploads(self):
        target = self.directory / "target"
        target.write_bytes(b"inert fixture")
        self.output.hardlink_to(target)
        self.reject_output()

    def test_oversized_file_never_uploads(self):
        self.output.write_bytes(b"x" * (MAX_BYTES + 1))
        self.reject_output()

    def test_differently_named_file_never_uploads(self):
        (self.directory / "other.txt").write_bytes(b"inert fixture")
        with self.assertRaises(FileNotFoundError):
            self.handoff("0", self.container, "")
        self.upload.assert_not_called()

    def reject_output(self):
        with self.assertRaises(ValueError):
            self.handoff("0", self.container, "")
        self.upload.assert_not_called()
