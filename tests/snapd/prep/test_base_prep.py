import hashlib
import importlib.util
import io
import struct
import subprocess
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

import orchestration
import request
import selection

ROOT = Path(__file__).resolve().parents[1]
HOST = ROOT / "vm/host_request.py"
CIDATA = ROOT / "vm/make-cidata.py"


def load_host():
    spec = importlib.util.spec_from_file_location("host_request", HOST)
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, {"lab_request": types.ModuleType("lab_request")}):
        spec.loader.exec_module(module)
    return module


class PreparationTests(unittest.TestCase):
    def test_confirmation_required(self):
        with self.assertRaises(ValueError):
            orchestration.prepare(None, confirmed=False)

    def test_selection_rejects_incomplete_inventory(self):
        facts = selection.Facts(frozenset(), frozenset(), False, False)
        with self.assertRaises(selection.SelectionError):
            selection.select_support(facts)

    def test_selection_rejects_trio(self):
        facts = selection.Facts(frozenset(), frozenset({"snapd"}), True, False)
        with self.assertRaises(selection.SelectionError):
            selection.select_support(facts)

    def test_selection_requires_confirmed_snappy_absence(self):
        facts = selection.Facts(frozenset(), frozenset(), True, None)
        with self.assertRaises(selection.SelectionError):
            selection.select_support(facts)

    def test_request_rejects_rpm_wal_even_if_empty(self):
        backend = mock.Mock()
        backend.exists.side_effect = lambda path: path == request.DATABASE + "-wal"
        with self.assertRaisesRegex(ValueError, "not quiescent"):
            request.measurement_request(
                backend, lambda *_: True, producer="producer", key="key",
                rpms=("a", "b", "c"), destination="destination",
            )
        backend.run_request.assert_not_called()

    def test_request_rejects_duplicate_rpms(self):
        backend = mock.Mock()
        backend.exists.return_value = False
        with self.assertRaisesRegex(ValueError, "distinct"):
            request.measurement_request(
                backend, lambda *_: True, producer="producer", key="key",
                rpms=("a", "a", "c"), destination="destination",
            )


class HostFrameTests(unittest.TestCase):
    def test_valid_frame(self):
        payload = b'{"version":1}'
        frame = struct.pack(">Q", len(payload)) + hashlib.sha256(payload).digest() + payload
        self.assertEqual(load_host().read_frame(io.BytesIO(frame)), payload)

    def test_invalid_hash_is_rejected(self):
        frame = struct.pack(">Q", 1) + bytes(32) + b"x"
        with self.assertRaises(ValueError):
            load_host().read_frame(io.BytesIO(frame))

    def test_empty_payload_is_rejected(self):
        frame = struct.pack(">Q", 0) + hashlib.sha256(b"").digest()
        with self.assertRaises(ValueError):
            load_host().read_frame(io.BytesIO(frame))

    def test_extra_bytes_are_rejected(self):
        payload = b"x"
        frame = struct.pack(">Q", 1) + hashlib.sha256(payload).digest() + payload + b"x"
        with self.assertRaises(ValueError):
            load_host().read_frame(io.BytesIO(frame))

    def test_cidata_wrapper_owns_exit_marker(self):
        result = subprocess.run(
            [sys.executable, str(CIDATA), "--print-user-data"],
            check=True, capture_output=True,
        )
        self.assertEqual(result.stdout.count(b"SNAPDLAB_BASE_EXIT="), 1)
        self.assertIn(b"guest_export.py --confirm-laboratory-stage-channel", result.stdout)


if __name__ == "__main__":
    unittest.main()
