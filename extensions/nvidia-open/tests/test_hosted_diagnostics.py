import contextlib
import io
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from candidate_archive_fixture import load

host = load("hosted-handoff-run.py")
container = load("hosted-handoff-container.py")
candidate = load("handoff-candidate.py")


class DiagnosticTests(unittest.TestCase):
    def test_only_canonical_stages_are_accepted(self):
        stages = {
            "docker_build", "docker_run", "rpm_verify", "vendor_extract",
            "recipe_build", "candidate_run", "candidate_build", "candidate_notices",
            "candidate_assemble", "candidate_pack", "candidate_relay",
        }
        self.assertEqual(host.diagnostics.STAGES, stages)
        for stage in stages:
            with self.subTest(stage=stage):
                self.assertIsNotNone(host.diagnostics.parse(f"stage={stage} rc=1\n".encode()))
        for stage in ("notice_verify", "unknown", "candidate_notice"):
            with self.subTest(stage=stage):
                self.assertIsNone(host.diagnostics.parse(f"stage={stage} rc=1\n".encode()))

    def test_missing_or_inaccessible_diagnostics_is_safe(self):
        scripts = ("hosted-handoff-run.py", "hosted-handoff-container.py", "handoff-candidate.py")
        source = Path(__file__).resolve().parents[1] / "bin"
        for script in scripts:
            for inaccessible in (False, True):
                with self.subTest(script=script, inaccessible=inaccessible), \
                     tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    shutil.copyfile(source / script, root / script)
                    if inaccessible:
                        (root / "handoff-diagnostics.py").mkdir()
                    result = subprocess.run(
                        [sys.executable, str(root / script)], capture_output=True, text=True,
                        check=False,
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, "")
                    self.assertEqual(result.stderr, "hosted handoff failed\n")

    def test_docker_failures_report_distinct_stages_without_output(self):
        for stage in ("docker_build", "docker_run"):
            with self.subTest(stage=stage), patch.object(host.subprocess, "run") as run:
                run.return_value = subprocess.CompletedProcess([], 23, b"SECRET", b"SECRET")
                with self.assertRaises(host.StageFailure) as failure:
                    host.run_quiet(["docker"], stage=stage)
                self.assertEqual(str(failure.exception), f"stage={stage} rc=23")

    def test_nested_diagnostic_is_strictly_validated(self):
        for output, expected in (
            (b"stage=candidate_pack rc=19\n", "stage=candidate_pack rc=19"),
            (b"stage=candidate_pack rc=19 SECRET", "stage=docker_run rc=1"),
            (b"stage=SECRET rc=19\n", "stage=docker_run rc=1"),
        ):
            with self.subTest(output=output), patch.object(host.subprocess, "run") as run:
                run.return_value = subprocess.CompletedProcess([], 1, b"SECRET", output)
                with self.assertRaises(host.StageFailure) as failure:
                    host.run_quiet(["docker"], stage="docker_run", nested=True)
                self.assertEqual(str(failure.exception), expected)

    def test_candidate_stage_reports_exit_code_without_output(self):
        with patch.object(candidate.subprocess, "Popen") as popen, \
             patch.object(candidate, "kill_group"):
            popen.return_value.wait.return_value = 17
            with self.assertRaises(candidate.StageFailure) as failure:
                candidate.run_stage("pack", ["SECRET"], {}, Path("/tmp"), 1, 1, lambda: None)
            self.assertEqual((failure.exception.stage, failure.exception.rc), ("candidate_pack", 17))

    def test_container_discards_sensitive_exception(self):
        error = subprocess.CalledProcessError(11, ["SECRET"], output="SECRET", stderr="SECRET")
        with patch.object(container.subprocess, "run", side_effect=error), \
             self.assertRaises(container.StageFailure) as failure:
            container.execute(["SECRET"], stage="recipe_build")
        self.assertEqual(str(failure.exception), "stage=recipe_build rc=11")

    def test_candidate_token_passes_through_container_and_host(self):
        error = subprocess.CalledProcessError(
            1, ["SECRET"], output="SECRET", stderr="stage=candidate_pack rc=19\n"
        )
        with patch.object(container.subprocess, "run", side_effect=error), \
             self.assertRaises(container.StageFailure) as failure:
            container.execute(["SECRET"], stage="candidate_run", nested=True)
        token = f"{failure.exception}\n".encode()
        with patch.object(host.subprocess, "run", side_effect=subprocess.CalledProcessError(
            1, ["SECRET"], output=b"SECRET", stderr=token
        )), self.assertRaises(host.StageFailure) as result:
            host.run_quiet(["SECRET"], stage="docker_run", nested=True)
        with patch.object(host, "main", side_effect=result.exception), \
             contextlib.redirect_stderr(io.StringIO()) as output:
            self.assertEqual(host.entrypoint(), 1)
        self.assertEqual(output.getvalue(), "hosted handoff failed: stage=candidate_pack rc=19\n")

    def test_unexpected_exception_is_fixed(self):
        with patch.object(host, "main", side_effect=RuntimeError("SECRET")), \
             patch.object(host.sys, "argv", ["script", "build"]), \
             contextlib.redirect_stderr(io.StringIO()) as output:
            self.assertEqual(host.entrypoint(), 1)
        self.assertEqual(output.getvalue(), "hosted handoff failed\n")
