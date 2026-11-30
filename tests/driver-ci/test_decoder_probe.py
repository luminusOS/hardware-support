import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import decoder_probe


class DecoderProbeTests(unittest.TestCase):
    def test_available_zstd_skips_fallback(self):
        with (
            patch("decoder_probe.shutil.which", return_value="/usr/bin/zstd"),
            patch("decoder_probe.subprocess.run") as run,
        ):
            self.assertEqual(decoder_probe.probe(), 60)
        run.assert_not_called()

    def test_missing_zstd_attempts_direct_exec_in_effective_tmpdir(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {"TMPDIR": tmp}),
            patch("decoder_probe.shutil.which", return_value=None),
        ):
            for error, status in ((None, 61), (PermissionError(), 62), (OSError(), 63)):
                with self.subTest(status=status):
                    def direct_exec(argv, failure=error, **options):
                        executable, = argv
                        self.assertEqual(Path(executable).parent.parent, Path(tmp))
                        self.assertTrue(os.access(executable, os.X_OK))
                        self.assertEqual(options["stdout"], subprocess.DEVNULL)
                        self.assertEqual(options["stderr"], subprocess.DEVNULL)
                        if failure is not None:
                            raise failure
                        return subprocess.CompletedProcess(argv, 0)

                    with patch("decoder_probe.subprocess.run", side_effect=direct_exec):
                        self.assertEqual(decoder_probe.probe(), status)
                    self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_host_reports_stock_denial_and_requires_available_explicit_zstd(self):
        with tempfile.TemporaryDirectory() as tmp:
            docker = Path(tmp) / "docker"
            docker.write_text("""\
#!/usr/bin/env bash
printf '%s\\n' 'PRIVATE-FIXTURE-OUTPUT'
printf '%s\\n' 'PRIVATE-FIXTURE-ERROR' >&2
case "$1" in
    build) cat >/dev/null ;;
    run)
        case "$*" in
            *luminus-decoder-probe:stock-*) exit 62 ;;
            *luminus-decoder-probe:zstd-*) exit "$FIXTURE_EXPLICIT_STATUS" ;;
            *) exit 99 ;;
        esac ;;
    image) exit 0 ;;
    *) exit 99 ;;
esac
""")
            docker.chmod(0o700)
            wrapper = Path(__file__).with_name("verify-decoder.sh")
            for explicit, expected in ((60, 0), (61, 1), (125, 1)):
                with self.subTest(explicit=explicit):
                    result = subprocess.run(
                        ["bash", wrapper],
                        env=os.environ | {
                            "PATH": f"{tmp}:{os.environ['PATH']}",
                            "RUNNER_TEMP": tmp,
                            "FIXTURE_EXPLICIT_STATUS": str(explicit),
                        },
                        capture_output=True, text=True, check=False, timeout=10,
                    )
                    self.assertEqual(result.returncode, expected)
                    self.assertIn("Stock: zstd unavailable; direct temporary execution denied", result.stdout)
                    self.assertEqual("Explicit zstd: zstd available on PATH" in result.stdout, expected == 0)
                    self.assertNotIn("PRIVATE-FIXTURE", result.stdout + result.stderr)
                    self.assertEqual(list(Path(tmp).iterdir()), [docker])
