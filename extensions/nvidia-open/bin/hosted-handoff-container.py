import hashlib
import importlib.util
import json
import os
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORK = Path("/work")
INPUTS = Path("/inputs")


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def execute(command, *, cwd=None):
    return subprocess.run(command, cwd=cwd, check=True, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                          timeout=7200).stdout.strip()


def main():
    os.umask(0o077)
    config = json.loads((WORK / "config.json").read_text())
    target = load("hosted-handoff-inputs").validate_target(config["target"])
    pins = load("hosted-handoff-inputs").validate_pins(config["pins"])
    rpm = INPUTS / "kernel-devel.rpm"
    with rpm.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != target["kernel_devel_sha256"]:
            raise ValueError("RPM hash mismatch")
    load("hosted-handoff-rpm").verify(rpm)
    extract = WORK / "extract"
    extract.mkdir(mode=0o700)
    execute(["sh", str(INPUTS / "vendor.run"), "--extract-only", "--target", str(extract / "files")],
            cwd=extract)
    vendor = load("hosted-handoff-notices")
    files = vendor.validate_vendor_notices(extract / "files", pins)
    source = INPUTS / "source.tar.gz"
    copying = WORK / "COPYING"
    vendor.extract_copying(source, copying, pins["kernel-open-COPYING"])
    build_root = WORK / "vendor"
    build_root.mkdir(mode=0o700)
    output = Path(execute(["bash", str(HERE / "build-candidate.sh"),
                           str(INPUTS / "vendor.run"), str(build_root)]))
    if output.is_symlink() or not output.resolve().is_relative_to(build_root.resolve()):
        raise ValueError("invalid build output")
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
    ])


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        raise SystemExit("offline handoff failed") from None
