import hashlib
import importlib.util
import os
import stat
import sys
from pathlib import Path

PINS = {
    "7.3.4-300.fc45.x86_64": "15fee909a66e996421444d42fff9a1a1555fc6689abdb45f01fe72d65dc8f59e",
    "7.3.6-300.fc45.x86_64": "7b78618384afb3bd544258f01fd221df92bfc0c446b3b61ee34857d14769910c",
}


def verify_digest(rpm, expected):
    try:
        fd = os.open(rpm, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise ValueError("cannot safely open kernel-devel RPM") from error
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size <= 0:
            raise ValueError("kernel-devel RPM must be a non-empty regular unlinked file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(fd)
        if (after.st_nlink != 1 or before.st_dev != after.st_dev or before.st_ino != after.st_ino
                or before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns):
            raise ValueError("kernel-devel RPM changed while hashing")
    finally:
        os.close(fd)
    if actual != expected:
        raise ValueError("kernel-devel SHA-256 mismatch")


def verify(kernel, rpm):
    if kernel not in PINS:
        raise ValueError("unsupported kernel target")
    verify_digest(rpm, PINS[kernel])


def verify_target(value, rpm):
    spec = importlib.util.spec_from_file_location(
        "assemble_local_candidate", Path(__file__).with_name("assemble-local-candidate.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    target = module.load_identity(value)
    module.validate_identity(target, module.TARGET)
    if target["architecture"] != "x86_64" or not target["kernel"].endswith(".x86_64"):
        raise ValueError("unsupported target architecture or kernel")
    verify_digest(rpm, target["kernel_devel_sha256"])
    return target["kernel"]


if __name__ == "__main__":
    try:
        if len(sys.argv) == 4 and sys.argv[1] == "--target-json":
            print(verify_target(sys.argv[2], Path(sys.argv[3])))
        elif len(sys.argv) == 3:
            verify(sys.argv[1], Path(sys.argv[2]))
        else:
            raise ValueError("expected kernel target and kernel-devel RPM")
    except (OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
