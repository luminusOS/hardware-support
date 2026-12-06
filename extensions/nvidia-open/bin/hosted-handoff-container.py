import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORK = Path("/work")
INPUTS = Path("/inputs")


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


try:
    diagnostics = load("handoff-diagnostics")
except Exception:  # noqa: BLE001
    print("hosted handoff failed", file=sys.stderr)
    raise SystemExit(1) from None
StageFailure = diagnostics.StageFailure


def execute(command, *, cwd=None, env=None, stage, nested=False):
    try:
        return subprocess.run(command, cwd=cwd, env=env, check=True, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE if nested else subprocess.DEVNULL,
                              text=True, timeout=7200).stdout.strip()
    except subprocess.CalledProcessError as error:
        failure = diagnostics.parse(error.stderr) if nested else None
        raise failure or StageFailure(stage, error.returncode) from None


def extract_vendor(run, extract):
    with tempfile.TemporaryDirectory(prefix=".launcher-tmp.", dir=extract) as launcher_tmp:
        execute(["sh", str(run), "--extract-only", "--target", str(extract / "files")],
                cwd=extract, env=os.environ | {"TMPDIR": launcher_tmp}, stage="vendor_extract")


def build_candidate(run, build_root):
    return execute(["bash", str(HERE / "build-candidate.sh"), str(run), str(build_root)],
                   env=os.environ | {"NVIDIA_RECIPE_LAUNCHER_TMP_IN_WORK": "1"},
                   stage="recipe_build")


def main():
    os.umask(0o077)
    config = json.loads((WORK / "config.json").read_text())
    target = load("hosted-handoff-inputs").validate_target(config["target"])
    pins = load("hosted-handoff-inputs").validate_pins(config["pins"])
    rpm = INPUTS / "kernel-devel.rpm"
    with rpm.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != target["kernel_devel_sha256"]:
            raise ValueError("RPM hash mismatch")
    rpm_helper = load("hosted-handoff-rpm")
    try:
        rpm_helper.verify(rpm)
    except rpm_helper.RpmCommandError as error:
        raise StageFailure("rpm_verify", error.rc) from None
    except Exception:  # noqa: BLE001
        raise StageFailure("rpm_verify", 1) from None
    extract = WORK / "extract"
    extract.mkdir(mode=0o700)
    extract_vendor(INPUTS / "vendor.run", extract)
    vendor = load("hosted-handoff-notices")
    files = vendor.validate_vendor_notices(extract / "files", pins)
    source = INPUTS / "source.tar.gz"
    copying = WORK / "COPYING"
    vendor.extract_copying(source, copying, pins["kernel-open-COPYING"])
    build_root = WORK / "vendor"
    build_root.mkdir(mode=0o700)
    output = Path(build_candidate(INPUTS / "vendor.run", build_root))
    if output.is_symlink() or not output.resolve().is_relative_to(build_root.resolve()):
        raise ValueError("invalid build output")
    with tempfile.TemporaryDirectory(dir=WORK, prefix="candidate-") as candidate_tmp:
        execute([
            "python3", str(HERE / "handoff-candidate.py"),
            "--target-json", config["target"], "--producer", config["producer"],
            "--pins-json", config["pins"], "--source-archive", str(source),
            "--kernel-devel-rpm", str(rpm),
            "--runtime-archive", str(output / "nvidia-runtime-620.70.06.tar.gz"),
            "--firmware-archive", str(output / "nvidia-firmware-ga10x-620.70.06.tar.gz"),
            "--nvidia-license", str(files["NVIDIA-LICENSE"]),
            "--nvidia-acknowledgements", str(files["NVIDIA-acknowledgements.html"]),
            "--nvidia-supported-gpus-license", str(files["NVIDIA-supported-gpus-LICENSE"]),
            "--kernel-open-copying", str(copying), "--dry-run",
            "--output-archive", "/work/out/candidate.tar",
        ], env=os.environ | {"TMPDIR": candidate_tmp}, stage="candidate_run", nested=True)


if __name__ == "__main__":
    try:
        main()
    except StageFailure as error:
        print(error, file=sys.stderr)
        raise SystemExit(1) from None
    except Exception:  # noqa: BLE001
        raise SystemExit("offline handoff failed") from None
