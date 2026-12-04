import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

BIN = Path(__file__).resolve().parents[1] / "bin"
OLD = "7.3.4-300.fc45.x86_64"
NEW = "7.3.6-300.fc45.x86_64"


class ModuleEntrypointTests(unittest.TestCase):
    def run_preflight(self, target, rpm_bytes, identity=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scripts = root / "scripts"
            scripts.mkdir()
            script = scripts / "build-modules.sh"
            script.write_bytes((BIN / "build-modules.sh").read_bytes())
            helper = (BIN / "kernel-pin.py").read_text()
            helper = helper.replace(
                "15fee909a66e996421444d42fff9a1a1555fc6689abdb45f01fe72d65dc8f59e",
                hashlib.sha256(b"old rpm").hexdigest(),
            ).replace(
                "7b78618384afb3bd544258f01fd221df92bfc0c446b3b61ee34857d14769910c",
                hashlib.sha256(b"new rpm").hexdigest(),
            )
            (scripts / "kernel-pin.py").write_text(helper)
            (scripts / "assemble-local-candidate.py").write_bytes(
                (BIN / "assemble-local-candidate.py").read_bytes()
            )
            source = root / "source"
            source.write_bytes(b"fixture source")
            rpm = root / "rpm"
            rpm.write_bytes(rpm_bytes)
            scratch = root / "scratch"
            scratch.mkdir(mode=0o700)
            tools = root / "tools"
            tools.mkdir()
            marker = root / "extractor"
            selection = root / "selection"
            stubs = {
                "sha256sum": "#!/bin/sh\ncat >/dev/null\nexit 0\n",
                "python3": (
                    "#!/bin/sh\nprintf '%s\\n' \"$2\" > \"$SELECTION\"\n"
                    f"exec {shlex.quote(sys.executable)} \"$@\"\n"
                ),
                "rpm2cpio": "#!/bin/sh\n: > \"$MARKER\"\nexit 17\n",
                "cpio": "#!/bin/sh\nexit 17\n",
            }
            for tool in ("gcc", "g++", "make", "tar", "modinfo"):
                stubs[tool] = "#!/bin/sh\nexit 99\n"
            for name, content in stubs.items():
                path = tools / name
                path.write_text(content)
                path.chmod(0o755)
            command = ["bash", str(script), str(source), str(rpm), str(scratch)]
            if identity is not None:
                command.extend(["--target-json", json.dumps(identity)])
            elif target is not None:
                command.append(target)
            result = subprocess.run(
                command,
                env=os.environ | {
                    "PATH": f"{tools}:{os.environ['PATH']}",
                    "MARKER": str(marker),
                    "SELECTION": str(selection),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(list(scratch.iterdir()), [])
            return result, marker.exists(), selection.read_text().strip() if selection.exists() else None

    def test_workstation_identity_selects_supplied_rpm_before_extraction(self):
        identity = {
            "version": "45.abcdef012345",
            "manifest": "sha256:" + "a" * 64,
            "architecture": "x86_64",
            "kernel": "7.4.0-300.fc45.x86_64",
            "kernel_devel_sha256": hashlib.sha256(b"workstation rpm").hexdigest(),
        }
        result, extracted, _ = self.run_preflight(None, b"workstation rpm", identity)
        self.assertEqual(result.returncode, 17, result.stderr)
        self.assertTrue(extracted)
        result, extracted, _ = self.run_preflight(None, b"wrong rpm", identity)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(extracted)
        nevra_only = {k: v for k, v in identity.items() if k != "kernel_devel_sha256"}
        result, extracted, _ = self.run_preflight(None, b"workstation rpm", nevra_only)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(extracted)

    def test_explicit_736_reaches_fake_extractor_only_after_pin_check(self):
        result, extracted, selected = self.run_preflight(NEW, b"new rpm")
        self.assertEqual(result.returncode, 17, result.stderr)
        self.assertTrue(extracted)
        self.assertEqual(selected, NEW)

    def test_default_734_refuses_736_rpm_before_extraction(self):
        result, extracted, selected = self.run_preflight(None, b"new rpm")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("kernel-devel SHA-256 mismatch", result.stderr)
        self.assertFalse(extracted)
        self.assertEqual(selected, OLD)

    def test_explicit_736_refuses_734_rpm_before_extraction(self):
        result, extracted, selected = self.run_preflight(NEW, b"old rpm")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("kernel-devel SHA-256 mismatch", result.stderr)
        self.assertFalse(extracted)
        self.assertEqual(selected, NEW)

    def test_unknown_and_path_targets_are_refused_before_extraction(self):
        for target in ("", "7.3.7", "../7.3.6-300.fc45.x86_64"):
            with self.subTest(target=target):
                result, extracted, selected = self.run_preflight(target, b"new rpm")
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(extracted)
                self.assertEqual(selected, target)
