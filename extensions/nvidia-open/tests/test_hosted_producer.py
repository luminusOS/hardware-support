import hashlib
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

from candidate_archive_fixture import BIN, assemble, check_candidate, load, packer
from test_assemble_local_candidate import make_modinfo_stub

KERNEL = "7.3.6-300.fc45.x86_64"
PRODUCER = {
    "repository": "fixture/nvidia",
    "commit": "a" * 40,
    "workflow": ".github/workflows/fixture.yml",
    "run_id": 1234,
    "attempt": 1,
}
TARGET = {
    "version": "45.20261130.0",
    "manifest": "sha256:" + "b" * 64,
    "architecture": "x86_64",
    "kernel": "0.0.0-fixture.x86_64",
    "kernel_devel_sha256": "c" * 64,
}
fetch = load("ci-fetch.py")


class Response(io.BytesIO):
    def __init__(self, data, endpoint):
        super().__init__(data)
        self.endpoint = endpoint

    def geturl(self):
        return self.endpoint


class FetchTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.dest = Path(temporary.name) / "payload"
        self.url = "https://download.nvidia.com/x"
        self.data = b"payload"
        self.sha = hashlib.sha256(self.data).hexdigest()

    def open_fixture(self, request, timeout=None):
        return Response(self.data, request)

    def test_accepts_matching_bytes(self):
        fetch.download(self.url, self.dest, self.sha, len(self.data), opener=self.open_fixture)
        self.assertEqual(self.dest.read_bytes(), self.data)
        self.assertEqual(self.dest.stat().st_mode & 0o777, 0o600)

    def test_hash_and_size_failures_leave_no_inputs(self):
        for pin, size, error in (("0" * 64, 7, "SHA-256 mismatch"), (self.sha, 3, "size")):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                fetch.download(self.url, self.dest, pin, size, opener=self.open_fixture)
            self.assertEqual(list(self.dest.parent.iterdir()), [])

    def test_refuses_unlisted_host_and_insecure_scheme(self):
        for url in ("http://download.nvidia.com/x", "https://example.com/x", "https://user@download.nvidia.com/x"):
            with self.subTest(url=url), self.assertRaisesRegex(ValueError, "URL"):
                fetch.download(url, self.dest, self.sha, 7, opener=self.open_fixture)
        with self.assertRaisesRegex(ValueError, "redirect"):
            fetch.download(
                self.url, self.dest, self.sha, 7, opener=lambda *args, **kwargs: Response(self.data, "https://bad.test/y")
            )

    def test_existing_destination_is_refused(self):
        self.dest.write_bytes(b"old")
        with self.assertRaises(FileExistsError):
            fetch.download(self.url, self.dest, self.sha, 7, opener=self.open_fixture)
        self.assertEqual(self.dest.read_bytes(), b"old")

    def test_fixed_kernel_and_source_pins_match_existing_module_recipe(self):
        planned = fetch.plan()
        manifest = json.loads(fetch.MANIFEST.read_text())
        self.assertEqual(set(planned), {"run", "source", "kernel-devel"})
        self.assertEqual(planned["run"]["url"], manifest["vendor_archive"]["url"])
        self.assertEqual(planned["run"]["sha256"], manifest["vendor_archive"]["sha256"])
        self.assertEqual(planned["run"]["size"], manifest["vendor_archive"]["size_bytes"])
        self.assertEqual(planned["kernel-devel"]["sha256"], load("kernel-pin.py").PINS[KERNEL])
        self.assertTrue(planned["kernel-devel"]["url"].endswith(f"/kernel-devel-{KERNEL}.rpm"))
        self.assertIn(f"source_sha={planned['source']['sha256']}\n", (BIN / "build-modules.sh").read_text())
        result = subprocess.run(
            [sys.executable, BIN / "ci-fetch.py", "7.3.4-300.fc45.x86_64", self.dest.parent],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(list(self.dest.parent.iterdir()), [])


class CandidateFixtureTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.inputs = self.root / "inputs"
        self.inputs.mkdir(mode=0o700)
        for name in assemble.FILES:
            (self.inputs / name).write_bytes(("tiny synthetic " + name).encode())
        if not (BIN / "module-receipt.py").is_file():
            self.fail("missing module-receipt.py")
        tools = make_modinfo_stub(self.root / "tools", TARGET["kernel"])
        with patch.dict(os.environ, {"PATH": f"{tools}:{os.environ['PATH']}"}):
            load("module-receipt.py").create(json.dumps(TARGET), self.inputs)

    def pack(self, label):
        directory = self.root / label
        directory.mkdir(mode=0o700)
        candidate = assemble.assemble(
            str(directory), PRODUCER, TARGET, [f"{name}={self.inputs / name}" for name in assemble.FILES],
            module_receipt=str(self.inputs / "module-receipt.json"),
        )
        archive = directory / "fixture.tar"
        return archive, packer.pack(candidate, archive)

    def test_two_packs_of_same_identity_are_byte_identical(self):
        first, first_report = self.pack("one")
        second, second_report = self.pack("two")
        self.assertEqual(first.read_bytes(), second.read_bytes())
        self.assertEqual(first_report, second_report)
        self.assertEqual(check_candidate(first, PRODUCER, TARGET), {
            "sha256": first_report["archive_sha256"],
            "size": first_report["archive_size"],
            "manifest_sha256": first_report["manifest_sha256"],
        })

    def test_identity_mismatches_are_refused(self):
        archive, _ = self.pack("one")
        with self.assertRaisesRegex(ValueError, "identity"):
            check_candidate(archive, PRODUCER | {"attempt": 2}, TARGET)
        with self.assertRaisesRegex(ValueError, "identity"):
            check_candidate(archive, PRODUCER, TARGET | {"kernel": "1.2.3-other"})

    def test_extra_canonical_member_is_refused_at_the_archive_ending(self):
        archive, _ = self.pack("one")
        with tarfile.open(archive, "r:") as source:
            members = [(m.name, source.extractfile(m).read()) for m in source.getmembers()]
        with tarfile.open(archive, "w", format=tarfile.USTAR_FORMAT) as output:
            for name, payload in members + [("extra", b"x")]:
                packer.add_bytes(output, name, payload)
        with self.assertRaisesRegex(ValueError, "^unexpected extra member: extra$"):
            check_candidate(archive, PRODUCER, TARGET)

    def test_reordered_canonical_members_are_refused_at_the_header(self):
        archive, _ = self.pack("one")
        with tarfile.open(archive, "r:") as source:
            members = [(m.name, source.extractfile(m).read()) for m in source.getmembers()]
        with tarfile.open(archive, "w", format=tarfile.USTAR_FORMAT) as output:
            for name, payload in reversed(members):
                packer.add_bytes(output, name, payload)
        with self.assertRaisesRegex(ValueError, "noncanonical header: candidate.json"):
            check_candidate(archive, PRODUCER, TARGET)

    def test_tampered_member_is_refused(self):
        archive, _ = self.pack("one")
        data = bytearray(archive.read_bytes())
        offset = data.index(b"tiny synthetic nvidia.ko")
        data[offset] ^= 1
        archive.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "does not match manifest claim: nvidia.ko"):
            check_candidate(archive, PRODUCER, TARGET)
