import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ENTRY = Path(__file__).resolve().parents[1] / "bin/ci-verify-recipes.sh"
PRIVATE = "::error::PRIVATE-FIXTURE 0123456789abcdef"
DOCKER = """\
#!/usr/bin/env bash
set -eu
printf '%s\\n' "$FIXTURE_PRIVATE" >&2
case "$1" in
    build) cat >/dev/null ;;
    run)
        printf '%s\\n' "$FIXTURE_PRIVATE"
        case "$FAULT" in
            startup) exit 125 ;;
            killed) exit 137 ;;
            client-killed) kill -KILL "$$" ;;
        esac
        for arg in "$@"; do
            if [[ $arg == type=bind,src=*,dst=/work ]]; then
                work=${arg#type=bind,src=}
                work=${work%,dst=/work}
            fi
        done
        while [[ $1 != bash ]]; do shift; done
        script=${5//\\/work/$work}
        script=${script//\\/recipe/$FIXTURE_RECIPE}
        bash "$2" "$3" "$4" "$script" "$6" "$7"
        ;;
    image) [[ $FAULT != cleanup ]] ;;
    *) exit 99 ;;
esac
"""


class RecipeDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.binaries = self.root / "bin"
        self.recipe = self.root / "recipe"
        self.runner = self.root / "runner"
        for directory in (self.binaries, self.recipe / "bin", self.runner):
            directory.mkdir(parents=True)
        self.wrapper = self.recipe / "bin" / ENTRY.name
        shutil.copyfile(ENTRY, self.wrapper)
        (self.recipe / "bin/ci-fetch.py").write_text(
            "import sys\nif sys.argv[1] == '--kernel': print('fixture')\n"
        )
        self.write_executable(self.binaries / "docker", DOCKER)
        for executable, fault in (("rpm", "inventory"), ("gcc", ""), ("g++", ""), ("sha256sum", "checksum")):
            self.write_executable(self.binaries / executable, f"""\
#!/usr/bin/env bash
printf '%s\\n' "$FIXTURE_PRIVATE"
printf '%s\\n' "$FIXTURE_PRIVATE" >&2
[[ $FAULT != "{fault}" ]]
""")
        (self.recipe / "bin/build-modules.sh").write_text("""\
printf '%s\\n' "$FIXTURE_PRIVATE" >&2
[[ $FAULT != module ]] || { printf '%s\\n' "$FIXTURE_PRIVATE"; exit 43; }
printf '%s\\n' "$3"
""")
        (self.recipe / "bin/build-candidate.sh").write_text("""\
printf '%s\\n' "$FIXTURE_PRIVATE"
printf '%s\\n' "$FIXTURE_PRIVATE" >&2
[[ $FAULT != vendor ]]
""")

    def write_executable(self, path, content):
        path.write_text(content)
        path.chmod(0o700)

    def run_fixture(self, fault):
        result = subprocess.run(
            ["bash", self.wrapper],
            env=os.environ | {
                "PATH": f"{self.binaries}:{os.environ['PATH']}",
                "RUNNER_TEMP": str(self.runner),
                "FIXTURE_RECIPE": str(self.recipe),
                "FIXTURE_PRIVATE": PRIVATE,
                "FAULT": fault,
            },
            capture_output=True, text=True, check=False, timeout=10,
        )
        self.assertEqual(list(self.runner.iterdir()), [])
        self.assertNotIn(PRIVATE, result.stdout + result.stderr)
        self.assertNotIn(str(self.root), result.stdout + result.stderr)
        return result

    def test_failures_identify_only_the_allowlisted_phase(self):
        for fault, phase in (
            ("inventory", "toolchain inventory"),
            ("module", "module build"),
            ("checksum", "module checksum"),
            ("vendor", "vendor packaging"),
            ("startup", "Docker startup or invocation; no trustworthy phase reported"),
            ("killed", "no trustworthy phase reported"),
            ("client-killed", "no trustworthy phase reported"),
        ):
            with self.subTest(fault=fault):
                result = self.run_fixture(fault)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "Input verification: passed\nFedora toolchain setup: passed\n")
                self.assertEqual(result.stderr, f"Offline recipe verification: failed ({phase})\n")

    def test_recipe_success_emits_only_fixed_status(self):
        result = self.run_fixture("none")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        self.assertEqual(
            result.stdout, "Input verification: passed\nFedora toolchain setup: passed\n"
                           "Offline recipe verification: passed\n"
        )

    def test_image_cleanup_failure_is_reported_without_raw_output(self):
        result = self.run_fixture("cleanup")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "Verification image cleanup: not confirmed\n")
