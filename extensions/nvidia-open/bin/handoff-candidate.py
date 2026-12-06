#!/usr/bin/env python3
import argparse
import hashlib
import importlib.util
import json
import math
import os
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
try:
    diagnostics_spec = importlib.util.spec_from_file_location("diagnostics", HERE / "handoff-diagnostics.py")
    diagnostics = importlib.util.module_from_spec(diagnostics_spec)
    diagnostics_spec.loader.exec_module(diagnostics)
except Exception:  # noqa: BLE001
    print("hosted handoff failed", file=sys.stderr)
    raise SystemExit(1) from None
spec = importlib.util.spec_from_file_location("assembler", HERE / "assemble-local-candidate.py")
assert spec and spec.loader
assembler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(assembler)
relay_spec = importlib.util.spec_from_file_location("relay_upload", HERE / "relay-upload.py")
assert relay_spec and relay_spec.loader
relay_upload = importlib.util.module_from_spec(relay_spec)
relay_spec.loader.exec_module(relay_upload)

INPUTS = {
    "source_archive": "source",
    "kernel_devel_rpm": "kernel-devel.rpm",
    "runtime_archive": "runtime",
    "firmware_archive": "firmware",
    "nvidia_license": "license",
    "nvidia_acknowledgements": "acknowledgements",
    "nvidia_supported_gpus_license": "gpu-license",
    "kernel_open_copying": "copying",
}
INPUT_LIMITS = {key: (512 << 20 if key == "kernel_devel_rpm" else
                      128 << 20 if key.endswith("_archive") else 4 << 20)
                for key in INPUTS}
NOTICES = {
    "NVIDIA-LICENSE": "nvidia_license",
    "NVIDIA-acknowledgements.html": "nvidia_acknowledgements",
    "NVIDIA-supported-gpus-LICENSE": "nvidia_supported_gpus_license",
    "kernel-open-COPYING": "kernel_open_copying",
    "open-gpu-kernel-modules-620.70.06.tar.gz": "source_archive",
}


class HandoffError(Exception):
    pass


class StageFailure(diagnostics.StageFailure, HandoffError):
    def __str__(self):
        return f"{self.stage.removeprefix('candidate_')} failed"


class Terminated(BaseException):
    pass


def snapshot(source, destination, checkpoint, *, limit):
    try:
        fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise HandoffError("cannot safely open input") from None
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise HandoffError("input must be a regular file")
        if before.st_size > limit:
            raise HandoffError("input exceeds size limit")
        digest = hashlib.sha256()
        size = 0
        with open(destination, "xb") as output:
            os.chmod(destination, 0o600)
            while chunk := os.read(fd, 1024 * 1024):
                checkpoint()
                size += len(chunk)
                if size > limit:
                    raise HandoffError("input exceeds size limit")
                digest.update(chunk)
                output.write(chunk)
        after = os.fstat(fd)
        if (size != before.st_size or
                (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                or after.st_nlink != 1):
            raise HandoffError("input changed while reading")
        return digest.hexdigest()
    finally:
        os.close(fd)


def kill_group(process, grace):
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def run_stage(name, command, env, cwd, timeout, grace, checkpoint):
    with tempfile.TemporaryFile(dir=cwd) as output:
        process = subprocess.Popen(command, env=env, cwd=cwd, stdin=subprocess.DEVNULL,
                                   stdout=output, stderr=subprocess.DEVNULL,
                                   start_new_session=True)
        try:
            deadline = time.monotonic() + timeout
            while True:
                checkpoint()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise HandoffError(f"{name} timed out")
                try:
                    status = process.wait(timeout=min(remaining, 0.1))
                    break
                except subprocess.TimeoutExpired:
                    continue
            checkpoint()
            if status:
                raise StageFailure({"build": "candidate_build", "notices": "candidate_notices",
                                    "assemble": "candidate_assemble", "pack": "candidate_pack",
                                    "relay": "candidate_relay"}.get(name, "candidate_run"), status)
        finally:
            kill_group(process, grace)
        output.seek(0)
        data = output.read(16385)
        if len(data) > 16384:
            raise HandoffError(f"{name} output too large")
        return data.decode("utf-8").strip()


def child_directory(value, scratch):
    path = Path(value)
    try:
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(scratch) or resolved == scratch or path.is_symlink():
            raise ValueError
        if not resolved.is_dir():
            raise ValueError
    except (OSError, ValueError):
        raise HandoffError("invalid stage output directory") from None
    return resolved


def save_archive(archive, destination, summary, checkpoint):
    destination = os.fspath(destination)
    absolute = destination.startswith("/")
    components = destination.split("/")
    if absolute:
        components = components[1:]
    if not components or any(part in ("", ".", "..") for part in components):
        raise HandoffError("invalid output archive path")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    temporary = ".handoff-" + secrets.token_hex(16)
    directory = os.open("/" if absolute else ".", flags)
    created = False
    try:
        for component in components[:-1]:
            next_directory = os.open(component, flags, dir_fd=directory)
            os.close(directory)
            directory = next_directory
        try:
            os.stat(components[-1], dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise HandoffError("output archive already exists")
        source = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            output = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=directory)
            created = True
            digest = hashlib.sha256()
            size = 0
            with os.fdopen(output, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                while chunk := os.read(source, 1024 * 1024):
                    checkpoint()
                    size += len(chunk)
                    digest.update(chunk)
                    stream.write(chunk)
            if size != summary["archive_size"] or digest.hexdigest() != summary["archive_sha256"]:
                raise HandoffError("packed archive changed")
            checkpoint()
            os.link(temporary, components[-1], src_dir_fd=directory, dst_dir_fd=directory,
                    follow_symlinks=False)
        finally:
            os.close(source)
    finally:
        try:
            if created:
                os.unlink(temporary, dir_fd=directory)
        finally:
            os.close(directory)


def run(args):
    target = assembler.load_identity(args.target_json)
    assembler.validate_identity(target, assembler.TARGET)
    if (target["architecture"] != "x86_64" or not target["kernel"].endswith(".x86_64")
            or args.target_json != json.dumps(target, sort_keys=True, separators=(",", ":"))):
        raise HandoffError("invalid or noncanonical target")
    producer = assembler.load_identity(args.producer)
    assembler.validate_identity(producer, assembler.PRODUCER)
    assembler.load_identity(args.pins_json)
    if not (math.isfinite(args.timeout) and args.timeout > 0
            and math.isfinite(args.shutdown_timeout) and args.shutdown_timeout > 0):
        raise HandoffError("invalid timeout")
    env = {key: os.environ[key] for key in ("PATH", "LANG", "LC_ALL", "TZ")
           if key in os.environ}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    credentials = ("ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    dry_run = getattr(args, "dry_run", False)
    output_archive = getattr(args, "output_archive", None)
    if output_archive is not None and not dry_run:
        raise HandoffError("output archive requires dry-run")
    if not dry_run:
        if not args.relay_url or not args.audience:
            raise HandoffError("relay URL and audience required")
        if any(not os.environ.get(key) for key in credentials):
            raise HandoffError("OIDC credentials unavailable")
        relay_env = env | {key: os.environ[key] for key in credentials}
    scratch = None
    terminated = False
    def terminate(_signum, _frame):
        nonlocal terminated
        terminated = True

    def checkpoint():
        if terminated:
            raise Terminated()

    previous = signal.signal(signal.SIGTERM, terminate)
    try:
        scratch = Path(tempfile.mkdtemp(prefix="handoff-")).resolve()
        os.chmod(scratch, 0o700)
        env.update({"HOME": str(scratch), "TMPDIR": str(scratch)})
        if not dry_run:
            relay_env.update({"HOME": str(scratch), "TMPDIR": str(scratch)})
        checkpoint()
        copies = {}
        for key, filename in INPUTS.items():
            copies[key] = scratch / filename
            digest = snapshot(getattr(args, key), copies[key], checkpoint, limit=INPUT_LIMITS[key])
            if key == "kernel_devel_rpm" and digest != target["kernel_devel_sha256"]:
                raise HandoffError("kernel-devel SHA-256 mismatch")
        def stage(name, script, arguments, stage_env=env):
            interpreter = "/bin/bash" if str(script).endswith(".sh") else sys.executable
            return run_stage(name, [interpreter, str(script), *map(str, arguments)],
                             stage_env, scratch, args.timeout, args.shutdown_timeout, checkpoint)

        modules = child_directory(stage("build", args.build_script, [
            copies["source_archive"], copies["kernel_devel_rpm"], scratch,
            "--target-json", args.target_json]), scratch)
        companion = scratch / "source-and-notices.tar.gz"
        notice_args = ["build", "--output", companion, "--pins-json", args.pins_json]
        for name, key in NOTICES.items():
            notice_args.extend(["--file", f"{name}={copies[key]}"])
        stage("notices", args.notices_script, notice_args)
        assemble_args = ["--output", scratch, "--target", args.target_json, "--producer",
                         args.producer, "--module-receipt", modules / "module-receipt.json"]
        for name in assembler.MODULES:
            assemble_args.extend(["--file", f"{name}={modules / name}"])
        for name, path in ((assembler.FILES[4], copies["runtime_archive"]),
                           (assembler.FILES[5], copies["firmware_archive"]),
                           (assembler.FILES[6], companion)):
            assemble_args.extend(["--file", f"{name}={path}"])
        candidate = child_directory(stage("assemble", args.assemble_script, assemble_args), scratch)
        archive = scratch / "candidate.tar"
        stage("pack", args.pack_script, ["--candidate", candidate, "--output", archive])
        digest = hashlib.sha256()
        fd = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not info.st_size:
                raise HandoffError("invalid packed archive")
            while chunk := os.read(fd, 1024 * 1024):
                checkpoint()
                digest.update(chunk)
            after = os.fstat(fd)
            if ((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                    != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                        after.st_ctime_ns)):
                raise HandoffError("packed archive changed")
        finally:
            os.close(fd)
        summary = {"archive_sha256": digest.hexdigest(), "archive_size": info.st_size}
        if dry_run and output_archive is not None:
            save_archive(archive, output_archive, summary, checkpoint)
        elif not dry_run:
            uploaded = stage("relay", args.relay_script, [archive, "--relay-url", args.relay_url,
                                                           "--audience", args.audience], relay_env)
            receipt = assembler.load_identity(uploaded)
            if (set(receipt) != {"archive_sha256", "archive_size", "archive_key", "receipt_key"}
                    or any(receipt[key] != value for key, value in summary.items())
                    or not relay_upload.valid_keys(receipt.get("archive_key"), receipt.get("receipt_key"))):
                raise HandoffError("relay receipt mismatch")
            summary.update({"archive_key": receipt["archive_key"], "receipt_key": receipt["receipt_key"]})
        return summary
    finally:
        primary = sys.exc_info()[1]
        try:
            if scratch is not None:
                try:
                    shutil.rmtree(scratch)
                except Exception:
                    print("handoff: scratch cleanup failed; private artifacts may remain",
                          file=sys.stderr)
                    if primary is None:
                        raise
        finally:
            signal.signal(signal.SIGTERM, previous)
        if terminated and primary is None:
            raise Terminated()


def main():
    parser = argparse.ArgumentParser(description="Privately build and upload an NVIDIA candidate")
    for name in ("target-json", "producer", "pins-json",
                 *(key.replace("_", "-") for key in INPUTS)):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--relay-url")
    parser.add_argument("--audience")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--output-archive")
    for name, default in (("build", "build-modules.sh"), ("notices", "source-and-notices.py"),
                          ("assemble", "assemble-local-candidate.py"),
                          ("pack", "pack-local-candidate.py"), ("relay", "relay-upload.py")):
        parser.add_argument("--" + name + "-script", default=str(HERE / default))
    parser.add_argument("--timeout", type=float, default=7200)
    parser.add_argument("--shutdown-timeout", type=float, default=5)
    args = parser.parse_args()
    if args.output_archive is not None and not args.dry_run:
        parser.error("--output-archive requires --dry-run")
    if not args.dry_run:
        missing = [flag for flag, value in (("--relay-url", args.relay_url),
                                             ("--audience", args.audience)) if not value]
        if missing:
            parser.error("the following arguments are required: " + ", ".join(missing))
    try:
        result = run(args)
    except Terminated:
        return 143
    except StageFailure as error:
        print(f"stage={error.stage} rc={error.rc}", file=sys.stderr)
        return 1
    except HandoffError:
        print("handoff failed", file=sys.stderr)
        return 1
    except (Exception, KeyboardInterrupt):  # noqa: BLE001
        print("handoff failed", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
