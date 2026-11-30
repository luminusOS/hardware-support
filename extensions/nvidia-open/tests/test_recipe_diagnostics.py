import hashlib
import json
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
    build) cat >/dev/null; [[ $FAULT != toolchain ]] ;;
    run)
        printf '%s\\n' "$FIXTURE_PRIVATE"
        case "$FAULT" in
            startup) exit 125 ;;
            docker-2) exit 2 ;;
            killed) exit 137 ;;
            client-killed) kill -KILL "$$" ;;
        esac
        cidfile=
        while [[ $1 != bash ]]; do
            arg=$1
            if [[ $arg == --cidfile ]]; then shift; cidfile=$1; fi
            if [[ $arg == type=bind,src=*,dst=/work ]]; then
                work=${arg#type=bind,src=}
                work=${work%,dst=/work}
            fi
            if [[ $arg == type=bind,src=*,dst=/inputs,readonly ]]; then
                pinned_inputs=${arg#type=bind,src=}
                pinned_inputs=${pinned_inputs%,dst=/inputs,readonly}
            fi
            shift
        done
        if [[ ${9:-normal} != normal ]]; then
            printf '%s\\n' "$9" >> "$FIXTURE_TRACE"
            [[ -z $(ls -A -- "$work") && ! -e $cidfile ]] || exit 99
            if [[ $FAULT == compare-no-cid ]]; then exit 60; fi
            if [[ $9 == with-module ]]; then
                printf '%064d\\n' 1 > "$cidfile"
            else
                printf '%064d\\n' 2 > "$cidfile"
            fi
        fi
        script=${5//\\/work/$work}
        script=${script//\\/recipe/$FIXTURE_RECIPE}
        script=${script//\\/inputs/${FIXTURE_INPUTS:-$pinned_inputs}}
        bash "$2" "$3" "$4" "$script" "${@:6}"
        ;;
    image)
        if [[ $2 == inspect ]]; then
            printf 'sha256:%064d\\n' 1
        else
            [[ $FAULT != cleanup && $FAULT != compare-image-cleanup ]]
        fi
        ;;
    container)
        [[ $2 == ls ]] || exit 99
        case "$FAULT" in
            compare-remnant) printf '%064d\\n' 1 ;;
            compare-daemon) exit 1 ;;
        esac
        ;;
    rm) exit 0 ;;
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

    def run_fixture(self, fault, inputs="", mode=None, compare=None):
        env = os.environ | {
            "PATH": f"{self.binaries}:{os.environ['PATH']}",
            "RUNNER_TEMP": str(self.runner),
            "FIXTURE_RECIPE": str(self.recipe),
            "FIXTURE_PRIVATE": PRIVATE,
            "FIXTURE_INPUTS": str(inputs),
            "FIXTURE_TRACE": str(self.root / "comparison-trace"),
            "TMPDIR": str(self.root),
            "FAULT": fault,
        }
        env.pop("NVIDIA_VENDOR_INTEGRITY_ONLY", None)
        env.pop("NVIDIA_COMPARE_EXTRACTION", None)
        if mode is not None:
            env["NVIDIA_VENDOR_INTEGRITY_ONLY"] = mode
        if compare is not None:
            env["NVIDIA_COMPARE_EXTRACTION"] = compare
        result = subprocess.run(
            ["bash", self.wrapper],
            env=env,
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
            ("vendor", "vendor packaging: no trustworthy subphase reported"),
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
        for mode in (None, "false"):
            with self.subTest(mode=mode):
                result = self.run_fixture("none", mode=mode)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stderr, "")
                self.assertEqual(
                    result.stdout, "Input verification: passed\nFedora toolchain setup: passed\n"
                                   "Offline recipe verification: passed\n"
                )

    def test_integrity_only_checks_the_staged_input_and_reports_fixed_status(self):
        launcher = """\
printf '%s\\n' "$FIXTURE_PRIVATE"
printf '%s\\n' "$FIXTURE_PRIVATE" >&2
[ "$#" -eq 1 ] && [ "$1" = --check ] || exit 99
exit "$FAULT"
"""
        (self.recipe / "bin/ci-fetch.py").write_text(
            "import os, sys\nfrom pathlib import Path\n"
            "if sys.argv[1] == '--kernel':\n    print('fixture')\n"
            "elif os.environ['FAULT'] == 'input':\n    sys.exit(1)\n"
            "else:\n"
            f"    (Path(sys.argv[1]) / 'NVIDIA-Linux-x86_64-620.70.06.run').write_text({launcher!r})\n"
        )
        for name in ("rpm", "gcc", "g++"):
            self.write_executable(self.binaries / name, "#!/usr/bin/env bash\nexit 99\n")
        (self.recipe / "bin/build-modules.sh").write_text("exit 99\n")
        (self.recipe / "bin/build-candidate.sh").write_text("exit 99\n")
        prepared = "Input verification: passed\nFedora toolchain setup: passed\n"
        passed = "Vendor integrity check: passed (optional MD5 may not have run)\n"
        mismatch = "Vendor integrity check: failed (launcher reported status 2)\n"
        unknown = "Vendor integrity check: failed (other or unknown failure)\n"
        for fault, code, stdout, stderr in (
            ("0", 0, prepared + passed, ""),
            ("2", 1, prepared, mismatch),
            ("19", 1, prepared, unknown),
            ("57", 1, prepared, unknown),
            ("124", 1, prepared, unknown),
            ("startup", 1, prepared, unknown),
            ("docker-2", 1, prepared, unknown),
            ("input", 1, "", "Input verification: failed\n"),
            ("toolchain", 1, "Input verification: passed\n", "Fedora toolchain setup: failed\n"),
        ):
            with self.subTest(fault=fault):
                result = self.run_fixture(fault, mode="true")
                self.assertEqual((result.returncode, result.stdout, result.stderr), (code, stdout, stderr))

    def test_invalid_integrity_selection_fails_before_preparation(self):
        result = self.run_fixture("none", mode=PRIVATE)
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (1, "", "Vendor integrity selection: invalid\n"))

    def test_comparison_and_integrity_modes_cannot_combine(self):
        result = self.run_fixture("none", mode="true", compare="true")
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (1, "", "Extraction comparison selection: invalid\n"))

    @unittest.skipIf(os.geteuid() == 0, "real vendor wrappers require non-root")
    def test_comparison_uses_real_extraction_wrappers_and_fails_closed(self):
        (self.recipe / "bin/build-modules.sh").write_text("""\
set -eu
[[ $FAULT != compare-module ]] || exit 19
printf '%s\\n' "$FIXTURE_PRIVATE" > "$3/module-marker"
printf '%s\\n' "$3"
""")
        passed = "extraction passed"
        failed = "extraction command returned nonzero"
        for fault, code, with_module, without_module in (
            ("compare-pass", 0, passed, passed),
            ("compare-with-fails", 1, failed, passed),
            ("compare-without-fails", 1, passed, failed),
            ("extract", 1, failed, failed),
            ("extract-124", 1, "extraction command returned 124", "extraction command returned 124"),
            ("compare-module", 1, None, None),
            ("compare-checksum", 1, None, None),
            ("extract-127", 1, None, None),
            ("pin", 1, None, None),
            ("compare-no-cid", 1, None, None),
            ("compare-remnant", 1, None, None),
            ("compare-daemon", 1, None, None),
            ("compare-image-cleanup", 1, None, None),
        ):
            with self.subTest(fault=fault):
                trace = self.root / "comparison-trace"
                trace.unlink(missing_ok=True)
                result = self.run_fixture(fault, self.install_vendor_fixture(fault), compare="true")
                self.assertEqual(result.returncode, code)
                if with_module is None:
                    self.assertEqual(result.stdout, "")
                    self.assertIn("Extraction comparison: inconclusive\n", result.stderr)
                else:
                    self.assertEqual(result.stdout, f"With module build: {with_module}\n"
                                                   f"Without module build: {without_module}\n")
                    self.assertEqual(result.stderr, "")
                arms = ["with-module"]
                if with_module is not None or fault == "compare-image-cleanup":
                    arms.append("without-module")
                self.assertEqual(trace.read_text().splitlines(), arms)

    def test_image_cleanup_failure_is_reported_without_raw_output(self):
        result = self.run_fixture("cleanup")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "Verification image cleanup: not confirmed\n")

    def install_vendor_fixture(self, fault):
        inputs = self.root / "inputs"
        inputs.mkdir(exist_ok=True)
        for name in ("build-candidate.sh", "package-nvidia.sh", "stage.py", "linkcheck.py"):
            shutil.copyfile(ENTRY.parent / name, self.recipe / "bin" / name)
        archive = inputs / "NVIDIA-Linux-x86_64-620.70.06.run"
        archive.write_text("""\
set -eu
printf '%s\\n' "$FIXTURE_PRIVATE" >&2
[ "$#" -eq 3 ] && [ "$1" = --extract-only ] && [ "$2" = --target ] && [ "$3" = files ] || exit 126
[ -z "${NVIDIA_RECIPE_STOP_AFTER_EXTRACTION+x}" ] || exit 126
[ -z "${NVIDIA_RECIPE_LAUNCHER_TMP_IN_WORK+x}" ] || exit 126
case "$FAULT" in
    launcher-tmp-ok|launcher-tmp-fail)
        case ${TMPDIR:-/tmp} in "$PWD"/.launcher-tmp.*) ;; *) exit 1 ;; esac
        [ -d "$TMPDIR" ] && [ ! -L "$TMPDIR" ] &&
            [ "$(stat -c '%u:%a' "$TMPDIR")" = "$(id -u):700" ] || exit 1
        probe=$(mktemp "$TMPDIR/empty.XXXXXXXX")
        chmod +x "$probe"
        "$probe"
        if [ "$FAULT" = launcher-tmp-fail ]; then exit 19; fi
        ;;
    launcher-tmp-standalone)
        [ "${TMPDIR:-}" = "$FIXTURE_CALLER_TMPDIR" ] || exit 1
        ;;
    compare-with-fails) [ ! -f ../../../../modules/module-marker ] || exit 19; mkdir files; exit 0 ;;
    compare-without-fails) [ -f ../../../../modules/module-marker ] || exit 19; mkdir files; exit 0 ;;
    compare-*) mkdir files; exit 0 ;;
    extract) exit 19 ;;
    extract-timeout) sleep 5 ;;
    extract-124) exit 124 ;;
    extract-signal) exit 143 ;;
    extract-after) mkdir .extracted-from ;;
esac
mkdir -p "$3/kernel-open/nvidia" "$3/kernel-open/common/inc"
printf '%s\\n' '-DNV_VERSION_STRING=\\"620.70.06\\"' > "$3/kernel-open/Kbuild"
printf '%s\\n' 'fixture' '620.70.06' > "$3/.manifest"
[ "$FAULT" != payload ] || printf '%s\\n' "$FIXTURE_PRIVATE" > "$3/.manifest"
printf '%s\\n' '#define NV_FIRMWARE_FOR_NAME(name)  "nvidia/" NV_VERSION_STRING "/" name ".bin"' \
    > "$3/kernel-open/nvidia/nv.c"
printf '%s\\n' 'NV_FIRMWARE_DECLARE_GSP("gsp_ga10x")' 'NV_FIRMWARE_DECLARE_GSP("ucodes_ga10x")' \
    'NV_FIRMWARE_CHIP_FAMILY_GA10X: return "ga10x"' > "$3/kernel-open/common/inc/nv-firmware.h"
printf '%s\\n' "$FIXTURE_PRIVATE" > "$3/LICENSE"
""")
        sha = hashlib.sha256(archive.read_bytes()).hexdigest()
        manifest = {
            "driver_version": "620.70.06",
            "vendor_archive": {
                "url": "https://invalid.test/",
                "sha256": "0" * 64 if fault == "pin" else sha,
                "size_bytes": archive.stat().st_size,
                "license_sha256": hashlib.sha256((PRIVATE + "\n").encode()).hexdigest(),
            },
            "reproducible_tar": {"mtime_epoch": 0},
            "system_allows": [],
            "loader_conflicts": [],
            "packages": [
                {"name": name, "version": "620.70.06", "files": [{"archive": "LICENSE", "install": "LICENSE"}]}
                for name in ("nvidia-runtime", "nvidia-firmware-ga10x")
            ],
        }
        manifest_path = self.recipe / "manifests/nvidia-620.70.06.json"
        manifest_path.parent.mkdir(exist_ok=True)
        manifest_path.write_text(json.dumps(manifest))
        self.write_executable(self.binaries / "sha256sum", """\
#!/usr/bin/env bash
if [[ $1 == --check ]]; then [[ $FAULT != compare-checksum && -f module-marker || $FAULT != compare-* ]]; exit $?; fi
if [[ $* == '-c SHA256SUMS' && $FAULT == final ]]; then
    printf '%s\\n' "$FIXTURE_PRIVATE" >&2
    exit 46
fi
exec /usr/bin/sha256sum "$@"
""")
        self.write_executable(self.binaries / "gzip", """\
#!/usr/bin/env bash
if [[ $FAULT == archive ]]; then
    printf '%s\\n' "$FIXTURE_PRIVATE" >&2
    exit 49
fi
if [[ -n ${FIXTURE_CALLER_TMPDIR:-} && $TMPDIR != "$FIXTURE_CALLER_TMPDIR" ]]; then exit 49; fi
exec /usr/bin/gzip "$@"
""")
        self.write_executable(self.binaries / "rm", """\
#!/usr/bin/env bash
if [[ $FAULT == extract-before && ${!#} == */vendor/files ]]; then
    printf '%s\\n' "$FIXTURE_PRIVATE" >&2
    exit 19
fi
exec /usr/bin/rm "$@"
""")
        self.write_executable(self.binaries / "timeout", """\
#!/usr/bin/env bash
case "$FAULT" in
    extract-killed) kill -KILL "$PPID"; exit 137 ;;
    extract-timeout) shift; exec /usr/bin/timeout 0.1s "$@" ;;
    extract-125) exec /usr/bin/timeout invalid-duration "${@:2}" ;;
    extract-126) exec /usr/bin/timeout "$1" /dev/null ;;
    extract-127) exec /usr/bin/timeout "$1" "$0.missing" ;;
esac
exec /usr/bin/timeout "$@"
""")
        if fault == "preconditions":
            archive.unlink()
        if fault == "unknown":
            (self.recipe / "bin/build-candidate.sh").unlink()
        return inputs

    @unittest.skipIf(os.geteuid() == 0, "real vendor wrappers require non-root")
    def test_real_vendor_wrappers_emit_only_allowlisted_status(self):
        for fault, phase in (
            ("none", None),
            ("preconditions", "vendor packaging: preconditions"),
            ("pin", "vendor packaging: pinned inputs"),
            ("extract-before", "vendor packaging: extraction command not reached"),
            ("extract", "vendor packaging: extraction command returned another nonzero status"),
            ("extract-timeout", "vendor packaging: extraction command returned 124"),
            ("extract-124", "vendor packaging: extraction command returned 124"),
            ("extract-125", "vendor packaging: extraction command returned 125"),
            ("extract-126", "vendor packaging: extraction command returned 126"),
            ("extract-127", "vendor packaging: extraction command returned 127"),
            ("extract-after", "vendor packaging: extraction command returned zero; marker write failed"),
            ("extract-killed", "vendor packaging: extraction command status unknown"),
            ("extract-signal", "vendor packaging: no trustworthy subphase reported"),
            ("payload", "vendor packaging: payload validation and staging"),
            ("archive", "vendor packaging: archive creation"),
            ("final", "vendor packaging: final verification and move"),
            ("unknown", "vendor packaging: no trustworthy subphase reported"),
        ):
            with self.subTest(fault=fault):
                result = self.run_fixture(fault, self.install_vendor_fixture(fault))
                if phase is None:
                    self.assertEqual(result.returncode, 0)
                    self.assertEqual(result.stderr, "")
                    self.assertTrue(result.stdout.endswith("Offline recipe verification: passed\n"))
                else:
                    self.assertEqual(result.returncode, 1)
                    self.assertNotIn("Offline recipe verification: passed", result.stdout)
                    self.assertEqual(result.stderr, f"Offline recipe verification: failed ({phase})\n")

    @unittest.skipIf(os.geteuid() == 0, "real vendor wrappers require non-root")
    def test_local_wrapper_keeps_raw_extraction_status(self):
        for fault, status in (("extract", 19), ("extract-124", 124), ("extract-signal", 143)):
            with self.subTest(fault=fault):
                inputs = self.install_vendor_fixture(fault)
                scratch = self.root / "local-scratch"
                scratch.mkdir(mode=0o700, exist_ok=True)
                env = os.environ | {
                    "PATH": f"{self.binaries}:{os.environ['PATH']}",
                    "FIXTURE_PRIVATE": PRIVATE,
                    "FAULT": fault,
                }
                env.pop("NVIDIA_RECIPE_PHASE_STATUS", None)
                result = subprocess.run(
                    ["bash", self.recipe / "bin/build-candidate.sh", next(inputs.glob("*.run")), scratch],
                    env=env, capture_output=True, text=True, check=False, timeout=10,
                )
                self.assertEqual(result.returncode, status)
                self.assertEqual(result.stdout, "")
                self.assertEqual(list(scratch.iterdir()), [])

    @unittest.skipIf(os.geteuid() == 0, "real vendor wrappers require non-root")
    def test_hosted_extraction_directly_executes_empty_file_in_launcher_scratch(self):
        fault = "launcher-tmp-ok"
        result = self.run_fixture(fault, self.install_vendor_fixture(fault))
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertTrue(result.stdout.endswith("Offline recipe verification: passed\n"))

    def test_packager_cleans_launcher_scratch_and_preserves_standalone_tmpdir(self):
        caller_tmp = self.root / "caller-tmp"
        caller_tmp.mkdir()
        env = os.environ | {
            "PATH": f"{self.binaries}:{os.environ['PATH']}",
            "FIXTURE_PRIVATE": PRIVATE,
            "FIXTURE_CALLER_TMPDIR": str(caller_tmp),
            "TMPDIR": str(caller_tmp),
            "SKIP_DOWNLOAD": "1",
        }
        env.pop("NVIDIA_RECIPE_PHASE_STATUS", None)
        env.pop("NVIDIA_RECIPE_LAUNCHER_TMP_IN_WORK", None)
        for fault, status, opt_in in (
            ("launcher-tmp-ok", 0, True),
            ("launcher-tmp-fail", 19, True),
            ("launcher-tmp-standalone", 0, False),
        ):
            with self.subTest(fault=fault):
                inputs = self.install_vendor_fixture(fault)
                work = self.root / fault
                selected_env = env | {"FAULT": fault}
                if opt_in:
                    selected_env["NVIDIA_RECIPE_LAUNCHER_TMP_IN_WORK"] = "1"
                result = subprocess.run(
                    ["bash", self.recipe / "bin/package-nvidia.sh", "--allow-any-workdir",
                     "--workdir", work, "--run-cache", next(inputs.glob("*.run"))],
                    env=selected_env, capture_output=True, text=True, check=False, timeout=10,
                )
                self.assertEqual(result.returncode, status)
                self.assertEqual(list((work / "vendor").glob(".launcher-tmp.*")), [])
                self.assertEqual((work / "vendor/.extracted-from").exists(), status == 0)
                self.assertEqual((work / "out/SHA256SUMS").exists(), status == 0)
                self.assertEqual(list(caller_tmp.iterdir()), [])
