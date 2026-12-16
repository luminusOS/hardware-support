import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("preflight", ROOT / "launch-preflight.py")
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)


class PreflightTests(unittest.TestCase):
    def test_trusted_receiver(self):
        with launcher.trusted_host() as accept:
            self.assertTrue(callable(accept))

    def test_current_sources_match_every_pin(self):
        work = ROOT.parent
        groups = [
            (launcher.PREP, {**launcher.PREP_FILES, "guest_export.py": launcher.EXPORT_HASH}),
            (work / "collector", launcher.COLLECTOR_FILES),
            (launcher.PRODUCER, launcher.PRODUCER_FILES),
            (ROOT, {"verify-inputs.sh": launcher.VERIFIER_SHA256,
                    "make-cidata.py": launcher.CIDATA_SHA256}),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for folder, pins in groups:
                for name, expected in pins.items():
                    with self.subTest(name=name):
                        launcher.pinned_copy(folder / name, Path(tmp) / name, expected)

    def test_changed_guest_source_stops_before_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "guest_export.py"
            source.write_bytes(b"changed")
            with self.assertRaises(RuntimeError):
                launcher.pinned_copy(source, Path(tmp) / "copy", launcher.EXPORT_HASH)

    def test_trusted_host_refuses_stale_prep(self):
        with patch.dict(launcher.PREP_FILES, {"lab_request.py": "0" * 64}), self.assertRaises(
            RuntimeError
        ), launcher.trusted_host():
            self.fail("accepted stale host dependencies")

    def test_offline_vm_and_named_request_port(self):
        argv = launcher.qemu_command("inputs.ext4", "cidata.img", "frame.sock")
        self.assertEqual(argv[argv.index("-nic") + 1], "none")
        self.assertEqual(sum("name=org.luminusos.snapd.request" in arg for arg in argv), 1)
        self.assertTrue(any("snapshot=on" in arg for arg in argv))
        self.assertTrue(any("readonly=on" in arg for arg in argv))
        self.assertIn("-no-reboot", argv)
        exercise = launcher.qemu_command("inputs", "cidata", "frame", reboot=True, inputs=Path("/media"))
        self.assertNotIn("-no-reboot", exercise)
        self.assertTrue(any("file=/media/" in arg and "snapshot=on" in arg for arg in exercise))

    def test_manifest_matches_frozen_set(self):
        manifest = ROOT / "rpm-manifest.sha256"
        self.assertEqual(launcher.digest(manifest), launcher.MANIFEST_HASH)
        self.assertEqual(len(set(manifest.read_text().splitlines())), 178)

    def test_exercise_requires_all_steps_once_and_in_order(self):
        steps = ["policy", "labelled", "mounted", "enabled", "api", "session", "snap", "stopped", "disabled", "rebooted"]
        lines = [f"SNAPDLAB_CHECK {step}\r\n".encode() for step in steps]
        self.assertTrue(launcher.exercise_complete(b"".join(lines)))
        for bad in ([], lines[:-1], lines[::-1], [*lines, lines[-1]], [*lines, b"SNAPDLAB_CHECK other\n"]):
            self.assertFalse(launcher.exercise_complete(b"".join(bad)))

    def test_real_exercise_sources_are_pinned(self):
        with tempfile.TemporaryDirectory() as tmp:
            launcher.stage_exercise(Path(tmp))
            self.assertTrue((Path(tmp) / "prep/exercise.py").is_file())
            self.assertTrue((Path(tmp) / "withdraw/owner.py").is_file())

    def test_wrapper_owns_the_exit_marker(self):
        result = subprocess.run(["/usr/bin/python3", str(ROOT / "make-cidata.py"),
                                 "--print-user-data"], check=True, capture_output=True)
        self.assertEqual(result.stdout.count(b"SNAPDLAB_BASE_EXIT="), 1)
        self.assertLess(result.stdout.index(b"mask --runtime --now serial-getty@ttyS0.service"),
                        result.stdout.index(b"exec 3> /dev/ttyS0"))
        self.assertIn(b"reboot --no-block", result.stdout)
        self.assertIn(b"exercise.py --recheck", result.stdout)
        self.assertIn(b"guest_export.py --confirm-laboratory-stage-channel", result.stdout)
