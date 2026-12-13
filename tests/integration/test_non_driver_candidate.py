import errno
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if not os.environ.get("IMAGES_CHECKOUT"):
    raise RuntimeError("IMAGES_CHECKOUT must name the images checkout for integration tests")
WORKFLOW = Path(os.environ["IMAGES_CHECKOUT"]) / ".github/scripts/workflow"
sys.path.insert(0, str(WORKFLOW))
import hardware_relay_archive as archive
import hardware_relay_contract as contract
import testing_feature_policy as policy

spec = importlib.util.spec_from_file_location(
    "local_feature_candidate", ROOT / "scripts/local-feature-candidate.py"
)
candidate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(candidate)

TARGET = {
    "version": "45.123456789abc", "manifest": "sha256:" + "b" * 64,
    "architecture": "x86_64", "kernel": "6.1.x86_64",
    "kernel_devel_sha256": "c" * 64,
}
PRODUCER = {
    "repository": "example/hardware", "commit": "a" * 40,
    "workflow": ".github/workflows/build.yml", "run_id": 123, "attempt": 2,
}
RECIPE = json.loads((ROOT / "tests/fixtures/non-driver-recipe.json").read_text())
RECIPE["files"] = tuple(RECIPE["files"])


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


class NonDriverCandidateTests(unittest.TestCase):
    def test_real_archive_passes_real_consumer_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "candidate.tar"
            candidate.create(output, RECIPE, PRODUCER, TARGET, {"service.raw": b"fixture"})
            raw = output.read_bytes()
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
                manifest = tar.extractfile("candidate.json").read()
            shape = contract.validate_untrusted_target(canonical(TARGET))
            record = contract.validate_untrusted_record(canonical({
                "schema": 1, "target_sha256": shape.sha256, "repository_id": 7,
                "producer": PRODUCER, "archive_size": len(raw),
                "archive_sha256": hashlib.sha256(raw).hexdigest(),
                "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
            }), shape)
            configured = policy.Producer(
                7, "example/hardware",
                "example/hardware/.github/workflows/build.yml@refs/heads/main",
                ("service.raw",), 2,
            )
            with patch.dict(policy.PRODUCERS, {"testservice": configured}):
                archive.validate_archive(io.BytesIO(raw), shape, record, feature_id="testservice")
                with self.assertRaises(ValueError):
                    archive.validate_archive(io.BytesIO(raw), shape, record, feature_id="nvidia-driver")

    def test_rejects_unexpected_files_without_creating_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "candidate.tar"
            with self.assertRaises(ValueError):
                candidate.create(output, RECIPE, PRODUCER, TARGET, {"other.raw": b"x"})
            self.assertFalse(output.exists())

    def test_rejects_unsafe_names_and_invalid_payloads(self):
        cases = (
            ({"feature_id": "../escape", "files": ("service.raw",)}, {"service.raw": b"x"}),
            ({"feature_id": "testservice", "files": ("../escape",)}, {"../escape": b"x"}),
            (RECIPE, {"service.raw": b""}),
            (RECIPE, {"service.raw": "not bytes"}),
        )
        with tempfile.TemporaryDirectory() as tmp:
            for recipe, files in cases:
                output = Path(tmp) / "candidate.tar"
                with self.subTest(recipe=recipe, files=files), self.assertRaises(ValueError):
                    candidate.create(output, recipe, PRODUCER, TARGET, files)
                self.assertFalse(output.exists())

    def test_unsupported_architecture_rejected_before_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "candidate.tar"
            with self.assertRaisesRegex(ValueError, "unsupported architecture"):
                candidate.create(
                    output, RECIPE, PRODUCER, TARGET | {"architecture": "aarch64"},
                    {"service.raw": b"fixture"},
                )
            self.assertFalse(output.exists())

    def test_local_entry_point_emits_candidate_without_registering_feature(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = root / "payload"
            payload.write_bytes(b"fixture")
            output = root / "candidate.tar"
            command = [
                sys.executable, str(ROOT / "scripts/local-feature-candidate.py"),
                "--recipe", str(ROOT / "tests/fixtures/non-driver-recipe.json"),
                "--producer", json.dumps(PRODUCER), "--target", json.dumps(TARGET),
                "--payload", f"service.raw={payload}", "--output", str(output),
            ]
            result = subprocess.run(command, capture_output=True, check=False, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            with tarfile.open(output, "r:") as tar:
                self.assertEqual(tar.extractfile("service.raw").read(), b"fixture")
            with self.assertRaises(ValueError):
                policy.producer_for("testservice")
            duplicate = subprocess.run(command, capture_output=True, check=False, timeout=10)
            self.assertNotEqual(duplicate.returncode, 0)

    def test_local_entry_point_refuses_payload_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "real"
            real.write_bytes(b"fixture")
            payload = root / "payload"
            payload.symlink_to(real)
            output = root / "candidate.tar"
            result = subprocess.run([
                sys.executable, str(ROOT / "scripts/local-feature-candidate.py"),
                "--recipe", str(ROOT / "tests/fixtures/non-driver-recipe.json"),
                "--producer", json.dumps(PRODUCER), "--target", json.dumps(TARGET),
                "--payload", f"service.raw={payload}", "--output", str(output),
            ], capture_output=True, check=False, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(output.exists())

    def test_local_entry_point_rejects_symlink_ancestors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "real"
            real.mkdir(mode=0o700)
            nested = real / "nested"
            nested.mkdir(mode=0o700)
            payload = nested / "payload"
            payload.write_bytes(b"fixture")
            link = root / "link"
            link.symlink_to(real, target_is_directory=True)
            for input_path, output in (
                (link / "nested/payload", root / "candidate.tar"),
                (payload, link / "nested/other-candidate.tar"),
            ):
                result = subprocess.run([
                    sys.executable, str(ROOT / "scripts/local-feature-candidate.py"),
                    "--recipe", str(ROOT / "tests/fixtures/non-driver-recipe.json"),
                    "--producer", json.dumps(PRODUCER), "--target", json.dumps(TARGET),
                    "--payload", f"service.raw={input_path}", "--output", str(output),
                ], capture_output=True, check=False, timeout=10)
                with self.subTest(input_path=input_path, output=output):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(output.exists())

    def test_recipe_requires_canonical_file_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "candidate.tar"
            with self.assertRaises(ValueError):
                candidate.create(
                    output, {"feature_id": "testservice", "files": ("b.raw", "a.raw")},
                    PRODUCER, TARGET, {"a.raw": b"a", "b.raw": b"b"},
                )
            self.assertFalse(output.exists())

    def test_two_file_candidate_requires_matching_consumer_policy_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "candidate.tar"
            candidate.create(
                output, {"feature_id": "testservice", "files": ("a.raw", "b.raw")},
                PRODUCER, TARGET, {"a.raw": b"a", "b.raw": b"b"},
            )
            raw = output.read_bytes()
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
                manifest = tar.extractfile("candidate.json").read()
            target = contract.validate_untrusted_target(canonical(TARGET))
            record = contract.validate_untrusted_record(canonical({
                "schema": 1, "target_sha256": target.sha256, "repository_id": 7,
                "producer": PRODUCER, "archive_size": len(raw),
                "archive_sha256": hashlib.sha256(raw).hexdigest(),
                "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
            }), target)
            for order, accepted in ((("a.raw", "b.raw"), True), (("b.raw", "a.raw"), False)):
                configured = policy.Producer(
                    7, "example/hardware",
                    "example/hardware/.github/workflows/build.yml@refs/heads/main",
                    order, 2,
                )
                with self.subTest(order=order), patch.dict(policy.PRODUCERS, {"testservice": configured}):
                    if accepted:
                        archive.validate_archive(io.BytesIO(raw), target, record, feature_id="testservice")
                    else:
                        with self.assertRaises(ValueError):
                            archive.validate_archive(io.BytesIO(raw), target, record, feature_id="testservice")

    def test_local_entry_point_rejects_bad_identity_and_duplicate_or_wrong_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = root / "payload"
            payload.write_bytes(b"fixture")
            for producer, arguments in (
                (PRODUCER | {"run_id": 0}, ["--payload", f"service.raw={payload}"]),
                (PRODUCER, ["--payload", f"other.raw={payload}"]),
                (PRODUCER, ["--payload", f"service.raw={payload}", "--payload", f"service.raw={payload}"]),
            ):
                output = root / "candidate.tar"
                command = [
                    sys.executable, str(ROOT / "scripts/local-feature-candidate.py"),
                    "--recipe", str(ROOT / "tests/fixtures/non-driver-recipe.json"),
                    "--producer", json.dumps(producer), "--target", json.dumps(TARGET),
                    "--output", str(output), *arguments,
                ]
                with self.subTest(producer=producer, arguments=arguments):
                    result = subprocess.run(command, capture_output=True, check=False, timeout=10)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(output.exists())

    def test_existing_output_is_never_replaced(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "candidate.tar"
            output.write_bytes(b"existing")
            with self.assertRaises(FileExistsError):
                candidate.create(output, RECIPE, PRODUCER, TARGET, {"service.raw": b"fixture"})
            self.assertEqual(output.read_bytes(), b"existing")

    def test_unsupported_anonymous_file_or_link_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "candidate.tar"
            original = os.open

            def unsupported(path, flags, *args, **kwargs):
                if flags & os.O_TMPFILE == os.O_TMPFILE:
                    raise OSError(errno.EOPNOTSUPP, "unsupported")
                return original(path, flags, *args, **kwargs)

            for name, replacement in (
                ("open", patch.object(candidate.os, "open", side_effect=unsupported)),
                ("link", patch.object(candidate, "link_candidate",
                                      side_effect=OSError(errno.EPERM, "unsupported"))),
                ("missing-tmpfile", patch.object(candidate.os, "O_TMPFILE", None)),
                ("missing-linkat", patch.object(candidate.ctypes, "CDLL", return_value=object())),
            ):
                with self.subTest(name=name), replacement, self.assertRaises(OSError):
                    candidate.create(output, RECIPE, PRODUCER, TARGET, {"service.raw": b"fixture"})
                self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_archive_is_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "first", Path(tmp) / "second"
            for output in (first, second):
                candidate.create(output, RECIPE, PRODUCER, TARGET, {"service.raw": b"fixture"})
            self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_producer_ids_above_consumer_limit_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            for field in ("run_id", "attempt"):
                output = Path(tmp) / "candidate.tar"
                with self.subTest(field=field), self.assertRaises(ValueError):
                    candidate.create(
                        output, RECIPE, PRODUCER | {field: 2**63},
                        TARGET, {"service.raw": b"fixture"},
                    )
                self.assertFalse(output.exists())

    def test_maximum_producer_ids_are_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "candidate.tar"
            candidate.create(
                output, RECIPE, PRODUCER | {"run_id": 2**63 - 1, "attempt": 2**63 - 1},
                TARGET, {"service.raw": b"fixture"},
            )
            self.assertTrue(output.is_file())

    def test_file_and_total_limits_fail_before_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "candidate.tar"
            with patch.object(candidate, "FILE_LIMIT", 4), self.assertRaises(ValueError):
                candidate.create(output, RECIPE, PRODUCER, TARGET, {"service.raw": b"12345"})
            self.assertFalse(output.exists())
            with patch.object(candidate, "TOTAL_LIMIT", 4), self.assertRaises(ValueError):
                candidate.create(output, RECIPE, PRODUCER, TARGET, {"service.raw": b"12345"})
            self.assertFalse(output.exists())

    def test_sigterm_during_write_leaves_no_final_or_temporary_file(self):
        script = """
import importlib.util, json, os, signal, sys, tarfile
spec = importlib.util.spec_from_file_location("candidate", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
original = tarfile.TarFile.addfile
def interrupt(self, *args, **kwargs):
    original(self, *args, **kwargs)
    self.fileobj.flush()
    print("BYTES_WRITTEN", os.fstat(self.fileobj.fileno()).st_size, flush=True)
    os.kill(os.getpid(), signal.SIGTERM)
tarfile.TarFile.addfile = interrupt
module.create(sys.argv[2], json.loads(sys.argv[3]) | {"files": ("service.raw",)},
              json.loads(sys.argv[4]), json.loads(sys.argv[5]), {"service.raw": b"fixture"})
"""
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(
                [sys.executable, "-c", script, str(ROOT / "scripts/local-feature-candidate.py"),
                 str(Path(tmp) / "candidate.tar"), json.dumps(RECIPE),
                 json.dumps(PRODUCER), json.dumps(TARGET)],
                capture_output=True,
                check=False,
                env=os.environ | {"PYTHONDONTWRITEBYTECODE": "1"},
                timeout=10,
            )
            self.assertEqual(result.returncode, 128 + 15)
            marker, size = result.stdout.strip().split()
            self.assertEqual(marker, b"BYTES_WRITTEN")
            self.assertGreater(int(size), 0)
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_sigkill_during_write_leaves_no_named_file(self):
        script = """
import importlib.util, json, os, signal, sys, tarfile
spec = importlib.util.spec_from_file_location("candidate", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
original = tarfile.TarFile.addfile
def interrupt(self, *args, **kwargs):
    original(self, *args, **kwargs)
    self.fileobj.flush()
    print("BYTES_WRITTEN", os.fstat(self.fileobj.fileno()).st_size, flush=True)
    os.kill(os.getpid(), signal.SIGKILL)
tarfile.TarFile.addfile = interrupt
module.create(sys.argv[2], json.loads(sys.argv[3]) | {"files": ("service.raw",)},
              json.loads(sys.argv[4]), json.loads(sys.argv[5]), {"service.raw": b"fixture"})
"""
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(
                [sys.executable, "-c", script, str(ROOT / "scripts/local-feature-candidate.py"),
                 str(Path(tmp) / "candidate.tar"), json.dumps(RECIPE),
                 json.dumps(PRODUCER), json.dumps(TARGET)],
                capture_output=True, check=False,
                env=os.environ | {"PYTHONDONTWRITEBYTECODE": "1"}, timeout=10,
            )
            self.assertEqual(result.returncode, -9, result.stderr)
            marker, size = result.stdout.strip().split()
            self.assertEqual(marker, b"BYTES_WRITTEN")
            self.assertGreater(int(size), 0)
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_sigkill_after_link_leaves_one_complete_file(self):
        script = """
import importlib.util, json, os, signal, sys
spec = importlib.util.spec_from_file_location("candidate", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
original = module.link_candidate
def interrupt(*args, **kwargs):
    original(*args, **kwargs)
    print("LINK_COMPLETE", flush=True)
    os.kill(os.getpid(), signal.SIGKILL)
module.link_candidate = interrupt
module.create(sys.argv[2], json.loads(sys.argv[3]) | {"files": ("service.raw",)},
              json.loads(sys.argv[4]), json.loads(sys.argv[5]), {"service.raw": b"fixture"})
"""
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "candidate.tar"
            result = subprocess.run(
                [sys.executable, "-c", script, str(ROOT / "scripts/local-feature-candidate.py"),
                 str(output), json.dumps(RECIPE), json.dumps(PRODUCER), json.dumps(TARGET)],
                capture_output=True, check=False,
                env=os.environ | {"PYTHONDONTWRITEBYTECODE": "1"}, timeout=10,
            )
            self.assertEqual(result.returncode, -9, result.stderr)
            self.assertIn(b"LINK_COMPLETE", result.stdout)
            self.assertEqual(list(Path(tmp).iterdir()), [output])
            self.assertEqual(output.stat().st_nlink, 1)
            with tarfile.open(output, "r:") as tar:
                self.assertEqual(tar.extractfile("service.raw").read(), b"fixture")

    def test_sigterm_after_commit_checkpoint_keeps_complete_candidate(self):
        script = """
import importlib.util, json, os, signal, sys
spec = importlib.util.spec_from_file_location("candidate", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
original = module.link_candidate
def interrupt(*args, **kwargs):
    os.kill(os.getpid(), signal.SIGTERM)
    return original(*args, **kwargs)
module.link_candidate = interrupt
module.create(sys.argv[2], json.loads(sys.argv[3]) | {"files": ("service.raw",)},
              json.loads(sys.argv[4]), json.loads(sys.argv[5]), {"service.raw": b"fixture"})
"""
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "candidate.tar"
            result = subprocess.run(
                [sys.executable, "-c", script, str(ROOT / "scripts/local-feature-candidate.py"),
                 str(output), json.dumps(RECIPE), json.dumps(PRODUCER), json.dumps(TARGET)],
                capture_output=True,
                check=False,
                env=os.environ | {"PYTHONDONTWRITEBYTECODE": "1"},
                timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(list(Path(tmp).iterdir()), [output])
            with tarfile.open(output, "r:") as tar:
                self.assertEqual(tar.extractfile("service.raw").read(), b"fixture")


if __name__ == "__main__":
    unittest.main()
