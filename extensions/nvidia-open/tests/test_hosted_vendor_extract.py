import hashlib
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "bin/hosted-handoff-container.py"
spec = importlib.util.spec_from_file_location("hosted_container", SCRIPT)
container = importlib.util.module_from_spec(spec)
spec.loader.exec_module(container)


class VendorExtractTests(unittest.TestCase):
    def test_handoff_scratch_is_inside_inherited_tmpdir(self):
        spec = importlib.util.spec_from_file_location(
            "handoff_tests", Path(__file__).with_name("test_handoff_candidate.py"),
        )
        handoff_tests = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(handoff_tests)
        fixture = handoff_tests.HandoffTest("test_happy_path_is_private")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        result = fixture.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        scratch = Path(fixture.records()[0][1][2])
        self.assertEqual(scratch.parent, fixture.scratch.resolve())
        self.assertTrue(scratch.name.startswith("handoff-"))
        self.assertFalse(scratch.exists())

    def test_candidate_uses_private_work_scratch_and_cleans_on_failure(self):
        for failure in (False, True):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                work = root / "work"
                inputs = root / "inputs"
                work.mkdir()
                inputs.mkdir()
                (inputs / "kernel-devel.rpm").write_bytes(b"rpm")
                (work / "config.json").write_text(json.dumps({
                    "target": "target", "pins": "pins", "producer": "producer",
                }))
                target = {"kernel_devel_sha256": hashlib.sha256(b"rpm").hexdigest()}
                inputs_helper = mock.Mock()
                inputs_helper.validate_target.return_value = target
                inputs_helper.validate_pins.return_value = {"kernel-open-COPYING": "pin"}
                rpm_helper = mock.Mock()
                notices = mock.Mock()
                notices.validate_vendor_notices.return_value = {
                    key: root / key for key in (
                        "NVIDIA-LICENSE", "NVIDIA-acknowledgements.html",
                        "NVIDIA-supported-gpus-LICENSE",
                    )
                }
                modules = {"hosted-handoff-inputs": inputs_helper,
                           "hosted-handoff-rpm": rpm_helper,
                           "hosted-handoff-notices": notices}
                seen = []

                def execute(command, *, env, stage, nested, work=work, seen=seen, failure=failure):
                    self.assertEqual(stage, "candidate_run")
                    self.assertTrue(nested)
                    candidate_tmp = Path(env["TMPDIR"])
                    self.assertEqual(candidate_tmp.parent, work)
                    self.assertTrue(candidate_tmp.name.startswith("candidate-"))
                    self.assertEqual(candidate_tmp.stat().st_mode & 0o777, 0o700)
                    seen.append(candidate_tmp)
                    if failure:
                        raise container.StageFailure(stage, 2)

                with (mock.patch.object(container, "WORK", work),
                      mock.patch.object(container, "INPUTS", inputs),
                      mock.patch.object(container, "load", side_effect=modules.get),
                      mock.patch.object(container, "extract_vendor"),
                      mock.patch.object(container, "build_candidate", return_value=str(work / "vendor" / "out")),
                      mock.patch.object(container, "execute", side_effect=execute),
                      mock.patch.dict(os.environ, {"TMPDIR": "/tmp"}),
                      mock.patch.object(container.os, "umask")):
                    if failure:
                        with self.assertRaises(container.StageFailure):
                            container.main()
                    else:
                        container.main()
                self.assertEqual(len(seen), 1)
                self.assertFalse(seen[0].exists())

    def test_recipe_build_enables_private_launcher_scratch(self):
        with (mock.patch.object(container, "execute", return_value="/work/vendor/output") as execute,
              mock.patch.dict(os.environ, {"NVIDIA_RECIPE_LAUNCHER_TMP_IN_WORK": "0"})):
            container.build_candidate(Path("/inputs/vendor.run"), Path("/work/vendor"))
        self.assertEqual(execute.call_args.kwargs["env"]["NVIDIA_RECIPE_LAUNCHER_TMP_IN_WORK"], "1")
        self.assertEqual(execute.call_args.kwargs["stage"], "recipe_build")

    def test_launcher_uses_private_work_scratch_instead_of_inherited_tmpdir(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            run = root / "vendor.run"
            run.write_text(
                'set -eu\n'
                '[ -d "$TMPDIR" ] && [ "$(stat -c %a "$TMPDIR")" = 700 ]\n'
                'probe=$(mktemp "$TMPDIR/probe.XXXXXXXX")\n'
                'chmod +x "$probe"\n'
                '"$probe"\n'
                '[ "$1" = --extract-only ] && [ "$2" = --target ]\n'
                'mkdir "$3"\n'
            )
            extract = root / "extract"
            extract.mkdir()
            with mock.patch.dict(os.environ, {"TMPDIR": "/proc"}):
                with self.assertRaises(container.StageFailure):
                    container.execute(
                        ["sh", str(run), "--extract-only", "--target", str(extract / "files")],
                        cwd=extract, stage="vendor_extract",
                    )
                container.extract_vendor(run, extract)
            self.assertTrue((extract / "files").is_dir())
            self.assertEqual(list(extract.glob(".launcher-tmp.*")), [])


if __name__ == "__main__":
    unittest.main()
