import os
import shutil
import subprocess
import tempfile
from pathlib import Path


def probe():
    if shutil.which("zstd") is not None:
        return 60
    try:
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR") or "/tmp") as scratch:
            executable = Path(scratch) / "decoder"
            shutil.copyfile("/usr/bin/true", executable)
            executable.chmod(0o700)
            try:
                result = subprocess.run(
                    [executable], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    check=False, timeout=5,
                )
            except PermissionError:
                return 62
            return 61 if result.returncode == 0 else 63
    except (OSError, subprocess.TimeoutExpired):
        return 63


if __name__ == "__main__":
    raise SystemExit(probe() if os.geteuid() else 63)
