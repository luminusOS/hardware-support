import os
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
PROBE = "tests/driver-ci/nvidia-prerequisites"
WORKFLOW = ROOT / ".github/workflows/nvidia-prerequisites.yml"
UTILITIES = ["grep", "mkdir", "mktemp", "chmod", "rm", "uname", "tail", "cksum",
             "awk", "zstd", "tar", "id", "chown", "md5sum", "cut", "head"]
DOCKER = r'''#!/usr/bin/env bash
set -euo pipefail
echo "docker private fixture" >&2
printf -v cid '%064d' 1
case $1 in
    build)
        cat > "$FIXTURE/dockerfile"
        echo "build private fixture"
        [[ $FAULT != build ]]
        ;;
    run)
        shift
        printf '%s\0' "$@" > "$FIXTURE/args"
        while [[ $1 != sh ]]; do
            case $1 in
                --cidfile)
                    case $FAULT in
                        missing-cid) ;;
                        invalid-cid) printf '%s\n%s' "$cid" 'raw fixture' > "$2" ;;
                        *) printf '%s' "$cid" > "$2" ;;
                    esac
                    ;;
                type=bind,src=*,dst=/work) work=${1#type=bind,src=}; work=${work%,dst=/work} ;;
            esac
            shift
        done
        [[ $(stat -c %a "$work") == 700 && $(stat -c %a "${work%/*}") == 700 ]]
        [[ $FAULT != run ]] || exit 125
        source=$3
        source=${source//\/tmp/$FIXTURE/guest-tmp}
        source=${source//\/work/$work}
        if [[ $FAULT == stdout ]]; then echo '::error::raw fixture'; fi
        PATH="$FIXTURE/guest-bin" "$REAL_SH" -c "$source"
        ;;
    container)
        [[ $* == "container ls --all --quiet --no-trunc --filter id=$cid" ]]
        case $FAULT in
            container-cleanup|container-remains) printf '%s\n' "$cid" ;;
            run|container-removed)
                if [[ ! -e $FIXTURE/container-removed ]]; then printf '%s\n' "$cid"; fi
                ;;
        esac
        ;;
    rm)
        [[ $* == "rm -f $cid" ]]
        touch "$FIXTURE/container-removed"
        [[ $FAULT != container-cleanup ]]
        ;;
    image)
        [[ $2 == rm ]]
        touch "$FIXTURE/image-removed"
        [[ $FAULT != image-cleanup && $FAULT != build ]]
        ;;
    *) exit 99 ;;
esac
'''


class NvidiaPrerequisiteTests(unittest.TestCase):
    def test_pr_workflow_contract(self):
        workflow = yaml.load(WORKFLOW.read_text(), Loader=yaml.BaseLoader)
        self.assertEqual(workflow, {
            "name": "NVIDIA launcher prerequisites (inert)",
            "on": {"pull_request": {"branches": ["main"]}},
            "permissions": {"contents": "read"},
            "jobs": {"probe": {
                "if": "github.repository_id == '1474434141'",
                "runs-on": "ubuntu-24.04",
                "timeout-minutes": "15",
                "steps": [
                    {
                        "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                        "with": {"persist-credentials": "false"},
                    },
                    {"name": "Probe recreated Fedora image", "shell": "bash", "run": f"bash {PROBE}.sh"},
                ],
            }},
        })

    def run_probe(self, fault):
        with tempfile.TemporaryDirectory() as temp:
            fixture = Path(temp)
            for name in ("guest-tmp", "guest-bin", "runner"):
                (fixture / name).mkdir()
            docker = fixture / "docker"
            docker.write_text(DOCKER)
            docker.chmod(0o700)
            for name in UTILITIES:
                if name == "zstd" and fault == "missing":
                    continue
                source = {
                    "mkdir": ('echo "mkdir raw fixture"; [[ $FAULT != work-dir ]] || exit 1; '
                              'exec /usr/bin/mkdir "$@"'),
                    "mktemp": ('echo "mktemp raw fixture" >&2; '
                               '[[ $FAULT != create || $* != *guest-tmp* ]] || exit 1; '
                               'exec /usr/bin/mktemp "$@"'),
                    "chmod": ('[[ -f $2 && ! -s $2 ]] || exit 1; '
                              'if [[ $2 == */exec-probe/* ]]; then '
                              '[[ -O ${2%/*} && $(/usr/bin/stat -c %a "${2%/*}") == 700 ]] || exit 1; '
                              '[[ $FAULT != work-deny ]] || exit 0; fi; '
                              'echo "chmod raw fixture"; echo "chmod raw fixture" >&2; '
                              'if [[ $* == *guest-tmp* ]]; then '
                              'case $FAULT in '
                              'deny) exit 0;; chmod) exit 1;; '
                              'disappeared) /usr/bin/rm -- "$2"; exit $?;; '
                              'replaced) /usr/bin/mv -- "$2" "$2.old" && : > "$2"; exit $?;; '
                              'symlink) /usr/bin/mv -- "$2" "$2.old" && /usr/bin/ln -s "$2.old" "$2"; exit $?;; '
                              'missing-interpreter) printf "#!/nonexistent-fixture-interpreter\\n" > "$2";; '
                              'nonempty) printf ":\\n" > "$2";; '
                              'other-status) printf "exit 7\\n" > "$2";; '
                              'esac; fi; '
                              'exec /usr/bin/chmod "$@"'),
                    "rm": 'exec /usr/bin/rm "$@"',
                }.get(name, "exit 0")
                utility = fixture / "guest-bin" / name
                utility.write_text(f"#!/bin/bash\n{source}\n")
                utility.chmod(0o700)
            result = subprocess.run(
                ["bash", ROOT / f"{PROBE}.sh"], capture_output=True, text=True, timeout=8, check=False,
                env=os.environ | {
                    "PATH": f"{fixture}:/usr/bin:/bin", "RUNNER_TEMP": str(fixture / "runner"),
                    "FIXTURE": temp, "FAULT": fault, "REAL_SH": "/bin/sh",
                },
            )
            if fault not in ("missing-cid", "invalid-cid", "container-remains"):
                self.assertEqual(len(list((fixture / "runner").iterdir())),
                                 int(fault == "container-cleanup"))
            self.assertTrue((fixture / "image-removed").is_file())
            if fault in ("run", "container-cleanup", "container-remains", "container-removed"):
                self.assertTrue((fixture / "container-removed").is_file())
            if fault == "pass":
                production = (ROOT / "extensions/nvidia-open/bin/ci-verify-recipes.sh").read_bytes()
                self.assertEqual((fixture / "dockerfile").read_bytes(),
                                 production.split(b"<<'DOCKERFILE'\n", 1)[1].split(b"\nDOCKERFILE", 1)[0] + b"\n")
                args = (fixture / "args").read_text().rstrip("\0").split("\0")
                self.assertEqual(args[:20], shlex.split(
                    "--rm --pull never --platform linux/amd64 --network none --log-driver none "
                    "--cap-drop ALL --security-opt no-new-privileges --read-only "
                    "--tmpfs /tmp:rw,nosuid,nodev,mode=1777 --env HOME=/tmp"
                ) + ["--user", f"{os.getuid()}:{os.getgid()}"])
                self.assertEqual(args[20], "--cidfile")
                self.assertEqual(args[22], "--mount")
                self.assertRegex(args[23], r"^type=bind,src=.*?/work,dst=/work$")
                self.assertRegex(args[24], r"^luminus-nvidia-prerequisites:[a-zA-Z0-9]+$")
                self.assertEqual(args[25:], ["sh", "-c", (ROOT / f"{PROBE}-guest.sh").read_text().rstrip("\n")])
            return result

    def test_fixed_measurements_and_confidentiality(self):
        for fault, status, tmp in (
            ("pass", 0, "pass"),
            ("container-removed", 0, "pass"),
            ("deny", 0, "direct-exec returned 126"),
            ("disappeared", 1, "direct-exec failed"),
            ("replaced", 1, "direct-exec failed"),
            ("symlink", 1, "direct-exec failed"),
            ("missing-interpreter", 1, "direct-exec failed"),
            ("nonempty", 1, "direct-exec failed"),
            ("other-status", 1, "direct-exec failed"),
            ("create", 1, "create/chmod failed"),
            ("chmod", 1, "create/chmod failed"),
            ("missing", 1, "pass"),
            ("work-dir", 1, "pass"),
            ("work-deny", 1, "pass"),
        ):
            with self.subTest(fault=fault):
                result = self.run_probe(fault)
                work = {"work-dir": "create/chmod failed", "work-deny": "direct-exec returned 126"}.get(fault, "pass")
                expected = [f"/tmp empty-file probe: {tmp}", f"/work empty-file probe: {work}"]
                expected += [
                    f"{name}: {'missing' if fault == 'missing' and name == 'zstd' else 'present'}"
                    for name in UTILITIES
                ]
                self.assertEqual(result.returncode, status)
                self.assertEqual(result.stderr, "")
                self.assertEqual(result.stdout.splitlines(), [f"Recreated image: {line}" for line in expected])

    def test_setup_transport_and_cleanup_fail_closed(self):
        for fault in ("build", "run", "stdout", "image-cleanup"):
            with self.subTest(fault=fault):
                result = self.run_probe(fault)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr, "Recreated image: probe inconclusive\n")

    def test_unconfirmed_container_teardown_withholds_measurements(self):
        for fault in ("missing-cid", "invalid-cid", "container-cleanup", "container-remains"):
            with self.subTest(fault=fault):
                result = self.run_probe(fault)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (1, "", "Recreated image: teardown inconclusive\n"))

    def test_shell_syntax(self):
        subprocess.run(["bash", "-n", ROOT / f"{PROBE}.sh"], check=True)
        subprocess.run(["sh", "-n", ROOT / f"{PROBE}-guest.sh"], check=True)
