import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ENTRY = Path(__file__).resolve().parents[1] / "bin/kernel-pin.py"
SPEC = importlib.util.spec_from_file_location("kernel_pin", ENTRY)
kernel_pin = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(kernel_pin)


class KernelPinTests(unittest.TestCase):
    def test_known_kernel_pins_are_distinct(self):
        self.assertEqual(
            kernel_pin.PINS["7.3.6-300.fc45.x86_64"],
            "7b78618384afb3bd544258f01fd221df92bfc0c446b3b61ee34857d14769910c",
        )
        self.assertEqual(
            kernel_pin.PINS["7.3.4-300.fc45.x86_64"],
            "15fee909a66e996421444d42fff9a1a1555fc6689abdb45f01fe72d65dc8f59e",
        )

    def test_wrong_kernel_bytes_and_unknown_target_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            rpm = Path(tmp) / "kernel.rpm"
            rpm.write_bytes(b"legacy")
            with patch.dict(kernel_pin.PINS, {
                "7.3.4-300.fc45.x86_64": hashlib.sha256(b"legacy").hexdigest(),
                "7.3.6-300.fc45.x86_64": hashlib.sha256(b"new").hexdigest(),
            }):
                kernel_pin.verify("7.3.4-300.fc45.x86_64", rpm)
                with self.assertRaises(ValueError):
                    kernel_pin.verify("7.3.6-300.fc45.x86_64", rpm)
                with self.assertRaises(ValueError):
                    kernel_pin.verify("other", rpm)
