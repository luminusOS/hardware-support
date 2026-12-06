import importlib.util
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
