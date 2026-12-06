import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from candidate_archive_fixture import load

runner = load("hosted-handoff-run.py")
ROOT = Path(__file__).resolve().parents[3]


class WorkflowTests(unittest.TestCase):
    def test_image_cleanup_checks_removal(self):
        cases = (
            ([subprocess.CompletedProcess([], 1, b"", b"Error: No such image: tag\n")], False),
            ([subprocess.CompletedProcess([], 0, b"[]", b""),
              subprocess.CompletedProcess([], 0, b"", b""),
              subprocess.CompletedProcess([], 1, b"", b"Error: No such image: tag\n")], False),
            ([subprocess.CompletedProcess([], 0, b"[]", b""),
              subprocess.CompletedProcess([], 1, b"", b"denied")], True),
            ([subprocess.CompletedProcess([], 0, b"[]", b""),
              subprocess.CompletedProcess([], 0, b"", b""),
              subprocess.CompletedProcess([], 0, b"[]", b"")], True),
            ([subprocess.CompletedProcess([], 1, b"", b"daemon unavailable")], True),
        )
        for responses, fails in cases:
            with self.subTest(responses=responses), tempfile.TemporaryDirectory() as tmp:
                scratch = Path(tmp) / "scratch"
                scratch.mkdir()
                with patch.object(runner.subprocess, "run", side_effect=responses):
                    if fails:
                        with self.assertRaises((ValueError, subprocess.SubprocessError)):
                            runner.cleanup(scratch, "tag")
                    else:
                        runner.cleanup(scratch, "tag")
                        self.assertFalse(scratch.exists())

    def test_workflow_is_dispatch_only_and_isolated(self):
        text = (ROOT / ".github/workflows/nvidia-open-handoff.yml").read_text()
        for item in ("workflow_dispatch:", "permissions: {}", "id-token: write",
                     "github.repository_id", "1474434141", "github.event_name",
                     "if: always()", "persist-credentials: false"):
            self.assertIn(item, text)
        self.assertNotIn("upload-artifact", text)
        self.assertNotIn("actions/cache", text)
        for line in text.splitlines():
            if "run:" in line:
                self.assertNotIn("${{ inputs.", line)

    def test_docker_is_offline_and_has_no_oidc(self):
        command = runner.docker_command("/scratch", "/recipe", "handoff:1", 1000, 1000)
        joined = " ".join(command)
        for item in ("--network none", "--read-only", "--cap-drop ALL",
                     "--security-opt no-new-privileges", "--log-driver none"):
            self.assertIn(item, joined)
        self.assertNotIn("ACTIONS_ID_TOKEN_REQUEST", joined)

    def test_public_summary_rejects_extra_and_invalid_fields(self):
        identity = {"run_id": 12, "run_attempt": 1, "sha": "a" * 40}
        digest = "b" * 64
        dry = runner.public_summary({"archive_sha256": digest, "archive_size": 10240},
                                    True, identity)
        self.assertEqual(dry["dry_run"], True)
        key = "candidates/1474434141/12/1/"
        upload = {"archive_sha256": digest, "archive_size": 10240,
                  "archive_key": key + "candidate.tar", "receipt_key": key + "receipt.json"}
        self.assertEqual(runner.public_summary(upload, False, identity)["archive_key"],
                         upload["archive_key"])
        for data in (upload | {"token": "secret"}, upload | {"archive_key": "evil\nsecret"}):
            with self.assertRaises(ValueError):
                runner.public_summary(data, False, identity)

    def test_cross_origin_redirect_rejected(self):
        with self.assertRaises(ValueError):
            runner.check_redirect("https://kojipkgs.fedoraproject.org/packages/kernel/a/b.rpm",
                                  "https://evil.test/packages/kernel/a/b.rpm")

    def test_publish_only_writes_public_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "work/out"
            out.mkdir(parents=True)
            archive = out / "candidate.tar"
            archive.write_bytes(b"x" * 10240)
            archive.chmod(0o600)
            output, summary = root / "output", root / "summary"
            env = {"GITHUB_RUN_ID": "12", "GITHUB_RUN_ATTEMPT": "1",
                   "GITHUB_SHA": "a" * 40, "GITHUB_OUTPUT": str(output),
                   "GITHUB_STEP_SUMMARY": str(summary)}
            receipt = {"archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                       "archive_size": 10240,
                       "archive_key": "candidates/1474434141/12/1/candidate.tar",
                       "receipt_key": "candidates/1474434141/12/1/receipt.json"}
            for dry in ("true", "false"):
                output.unlink(missing_ok=True)
                summary.unlink(missing_ok=True)
                with (patch.dict(os.environ, env | {"DRY_RUN": dry}),
                      patch.object(runner, "run_quiet", return_value=json.dumps(receipt).encode())):
                    runner.publish(root)
                text = output.read_text() + summary.read_text()
                self.assertNotIn(str(root), text)
                self.assertNotIn("token", text)
                self.assertIn(f"dry_run={dry}", text)
                self.assertEqual("archive_key=" in text, dry == "false")
