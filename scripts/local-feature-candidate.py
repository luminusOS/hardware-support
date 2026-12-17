import argparse
import ctypes
import hashlib
import importlib.util
import io
import json
import os
import re
import stat
import sys
import tarfile
from pathlib import Path

_path = Path(__file__).resolve().parents[1] / "extensions/nvidia-open/bin/assemble-local-candidate.py"
_spec = importlib.util.spec_from_file_location("candidate_identity", _path)
identity = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(identity)

FILE_LIMIT = 128 << 20
TOTAL_LIMIT = 256 << 20


def link_candidate(fd, directory, name):
    try:
        linkat = ctypes.CDLL(None, use_errno=True).linkat
    except AttributeError as exc:
        raise OSError("linkat unavailable") from exc
    linkat.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_int)
    linkat.restype = ctypes.c_int
    if linkat(fd, b"", directory, os.fsencode(name), 0x1000) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), name)


def open_directory(path):
    path = Path(path)
    if ".." in path.parts:
        raise ValueError("parent traversal is not allowed")
    fd = os.open("/" if path.is_absolute() else ".", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts:
            if part in ("/", "."):
                continue
            next_fd = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd
            )
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


def validate_recipe(recipe):
    if (type(recipe) is not dict or set(recipe) != {"feature_id", "files"}
            or type(recipe["feature_id"]) is not str
            or re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", recipe["feature_id"]) is None
            or type(recipe["files"]) is not tuple or not 0 < len(recipe["files"]) <= 64
            or any(type(name) is not str or re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}", name) is None
                   or name == "candidate.json" for name in recipe["files"])
            or len(set(recipe["files"])) != len(recipe["files"])
            or recipe["files"] != tuple(sorted(recipe["files"]))):
        raise ValueError("invalid recipe or files")


def create(output, recipe, producer, target, files):
    validate_recipe(recipe)
    if type(files) is not dict or set(files) != set(recipe["files"]):
        raise ValueError("invalid recipe or files")
    identity.validate_identity(producer, identity.PRODUCER)
    identity.validate_identity(target, identity.TARGET)
    if target["architecture"] != "x86_64":
        raise ValueError("unsupported architecture")
    if any(producer[field] >= 2**63 for field in ("run_id", "attempt")):
        raise ValueError("producer identity exceeds consumer limit")
    if (any(type(data) is not bytes or not 0 < len(data) <= FILE_LIMIT for data in files.values())
            or sum(map(len, files.values())) > TOTAL_LIMIT):
        raise ValueError("invalid payload")
    manifest = {
        "schema": 2, "feature_id": recipe["feature_id"], "producer": producer, "target": target,
        "files": {name: {"size": len(files[name]), "sha256": hashlib.sha256(files[name]).hexdigest()}
                  for name in recipe["files"]},
    }
    data = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(data) > identity.DOCUMENT_LIMIT:
        raise ValueError("manifest too large")
    output = Path(output)
    directory = open_directory(output.parent)
    try:
        state = os.fstat(directory)
        if state.st_uid != os.geteuid() or stat.S_IMODE(state.st_mode) != 0o700:
            raise ValueError("output directory must be private")
        with identity.cancellation_checkpoint(restore_handlers=True) as checkpoint:
            tmpfile = getattr(os, "O_TMPFILE", None)
            if tmpfile is None:
                raise OSError("O_TMPFILE unavailable")
            fd = os.open(".", tmpfile | os.O_RDWR, 0o600, dir_fd=directory)
            try:
                with os.fdopen(fd, "wb", closefd=False) as stream, tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as tar:
                    for name, content in [("candidate.json", data), *((name, files[name]) for name in recipe["files"])]:
                        checkpoint()
                        info = tarfile.TarInfo(name)
                        info.size = len(content)
                        info.mode = 0o600
                        info.uid = info.gid = info.mtime = 0
                        tar.addfile(info, io.BytesIO(content))
                checkpoint()
                link_candidate(fd, directory, output.name)
            finally:
                os.close(fd)
    finally:
        os.close(directory)


def read_bounded(path, limit):
    path = Path(path)
    directory = open_directory(path.parent)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    finally:
        os.close(directory)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 < before.st_size <= limit:
            raise ValueError("invalid input")
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_nlink")
        if len(data) != before.st_size or any(
            getattr(before, field) != getattr(after, field) for field in fields
        ):
            raise ValueError("input changed")
        return data


def read_recipe(path):
    recipe = identity.load_identity(read_bounded(path, identity.DOCUMENT_LIMIT).decode("utf-8"))
    if type(recipe) is not dict or type(recipe.get("files")) is not list:
        raise ValueError("invalid recipe")
    recipe["files"] = tuple(recipe["files"])
    validate_recipe(recipe)
    return recipe


def read_payloads(recipe, paths):
    if set(paths) != set(recipe["files"]):
        raise ValueError("payloads do not match recipe")
    files = {}
    total = 0
    for name, path in paths.items():
        files[name] = read_bounded(path, min(FILE_LIMIT, TOTAL_LIMIT - total))
        total += len(files[name])
    return files


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--recipe", required=True)
    parser.add_argument("--producer", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--payload", action="append", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    try:
        recipe = read_recipe(args.recipe)
        paths = {}
        for entry in args.payload:
            name, separator, path = entry.partition("=")
            if not separator or not name or not path or name in paths:
                raise ValueError("invalid payload arguments")
            paths[name] = path
        files = read_payloads(recipe, paths)
        create(args.output, recipe, identity.load_identity(args.producer),
               identity.load_identity(args.target), files)
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
        print("local candidate creation failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
