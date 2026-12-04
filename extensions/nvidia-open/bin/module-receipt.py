#!/usr/bin/env python3

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

DRIVER_VERSION = "620.70.06"
MODULE_SIG_TRAILER = b"~Module signature appended~\n"

spec = importlib.util.spec_from_file_location(
    "assembler", Path(__file__).with_name("assemble-local-candidate.py")
)
assert spec is not None and spec.loader is not None
assembler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(assembler)


def query_modinfo(path: Path, field: str) -> str:
    try:
        result = subprocess.run(
            ["modinfo", "-F", field, str(path)],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as error:
        raise ValueError(f"modinfo unavailable for {path.name}") from error
    if result.returncode != 0:
        raise ValueError(f"modinfo {field} failed for {path.name}")
    return result.stdout.strip()


def verify_unsigned_modinfo(path: Path, expected_kernel: str, expected_version: str) -> None:
    signer = query_modinfo(path, "signer")
    if signer != "":
        raise ValueError(f"signed kernel module refused: {path.name}")
    vermagic = query_modinfo(path, "vermagic")
    if not vermagic or len(vermagic.splitlines()) != 1 or vermagic.split()[0] != expected_kernel:
        raise ValueError(f"module vermagic does not match target kernel: {path.name}")
    version = query_modinfo(path, "version")
    if len(version.splitlines()) != 1 or version != expected_version:
        raise ValueError(f"module version does not match expected driver: {path.name}")


def copy_and_hash_module(source_path: Path, dest_path: Path, name: str) -> tuple[int, str, bytes]:
    try:
        src_fd = os.open(source_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise ValueError(f"cannot safely open module: {name}") from error
    copy_fd = None
    try:
        before = os.fstat(src_fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or not 0 < before.st_size <= assembler.FILE_LIMIT):
            raise ValueError(f"invalid module: {name}")
        copy_fd = os.open(dest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        digest = hashlib.sha256()
        trailer_len = len(MODULE_SIG_TRAILER)
        tail = b""
        total = 0
        while chunk := os.read(src_fd, 1 << 20):
            total += len(chunk)
            if total > assembler.FILE_LIMIT:
                raise ValueError(f"module grew beyond size limit: {name}")
            digest.update(chunk)
            tail = (tail + chunk)[-trailer_len:]
            view = memoryview(chunk)
            while view:
                view = view[os.write(copy_fd, view):]
        os.fsync(copy_fd)
        after = os.fstat(src_fd)
        if (total != before.st_size or after.st_nlink != 1
                or before.st_dev != after.st_dev or before.st_ino != after.st_ino
                or before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns):
            raise ValueError(f"module changed while hashing: {name}")
        return before.st_size, digest.hexdigest(), tail
    finally:
        if copy_fd is not None:
            os.close(copy_fd)
        os.close(src_fd)


def create(
    target_json: str,
    directory: str | os.PathLike[str],
    *,
    expected_version: str = DRIVER_VERSION,
) -> dict[str, object]:
    if expected_version != DRIVER_VERSION:
        raise ValueError(f"expected_version must match pinned driver {DRIVER_VERSION}")
    if threading.current_thread() is not threading.main_thread():
        raise RuntimeError("module receipt creation must run in the main thread")

    state = {"in_cleanup": False, "defer_signal": False, "terminated": False}

    def terminate(signum: int, _frame: object) -> None:
        state["terminated"] = True
        if state["in_cleanup"] or state["defer_signal"]:
            return
        raise SystemExit(128 + signum)

    previous_handler = signal.signal(signal.SIGTERM, terminate)
    try:
        return _create(target_json, directory, expected_version, state)
    finally:
        state["in_cleanup"] = True
        signal.signal(signal.SIGTERM, previous_handler)
        error = sys.exc_info()[1]
        if state["terminated"] and not (isinstance(error, SystemExit) and error.code == 143):
            raise SystemExit(143)


def _create(
    target_json: str,
    directory: str | os.PathLike[str],
    expected_version: str,
    state: dict[str, bool],
) -> dict[str, object]:
    target = assembler.load_identity(target_json)
    assembler.validate_identity(target, assembler.TARGET)
    if target["architecture"] != "x86_64" or not target["kernel"].endswith(".x86_64"):
        raise ValueError("unsupported target architecture or kernel")
    root = Path(directory)
    claims: dict[str, dict[str, int | str]] = {}
    private_dir = None
    state["defer_signal"] = True
    try:
        private_dir = Path(tempfile.mkdtemp(prefix="module-receipt-"))
        state["defer_signal"] = False
        if state["terminated"]:
            raise SystemExit(143)
        os.chmod(private_dir, 0o700)
        for name in assembler.MODULES:
            private_copy = private_dir / name
            size, digest, tail = copy_and_hash_module(root / name, private_copy, name)
            if tail == MODULE_SIG_TRAILER:
                raise ValueError(f"signed kernel module refused: {name}")
            verify_unsigned_modinfo(private_copy, str(target["kernel"]), expected_version)
            private_copy.unlink()
            claims[name] = {"size": size, "sha256": digest, "signer": ""}
    finally:
        state["in_cleanup"] = True
        if private_dir is not None:
            shutil.rmtree(private_dir, ignore_errors=False)
        error = sys.exc_info()[1]
        if state["terminated"] and not (isinstance(error, SystemExit) and error.code == 143):
            raise SystemExit(143)
        state["in_cleanup"] = False

    receipt: dict[str, object] = {"schema": 1, "target": target, "modules": claims}
    payload = json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n"
    receipt_path = root / "module-receipt.json"
    fd = os.open(receipt_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    complete = False
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        complete = True
    finally:
        if not complete:
            receipt_path.unlink(missing_ok=True)
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description="Write deterministic unsigned module receipt")
    parser.add_argument("--driver-version", default=DRIVER_VERSION)
    parser.add_argument("target_json")
    parser.add_argument("directory")
    args = parser.parse_args()
    try:
        create(
            args.target_json,
            args.directory,
            expected_version=args.driver_version,
        )
    except (OSError, ValueError) as error:
        print(f"module-receipt: {error}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
