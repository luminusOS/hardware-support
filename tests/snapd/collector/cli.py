"""Offline command line of the snapd measurement collector.

``validate`` checks a measurement request (and optionally a SELinux label map)
against the JSON v1 contract. ``measure`` reads a request and prints the label
map consumed by ``producer.py build --selinux-labels``.
"""

import argparse
import contextlib
import hashlib
import importlib.util
import os
import stat
import sys
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType
from typing import BinaryIO, NoReturn

MAX_REQUEST = 16 * 1024 * 1024
MAX_LABELS = 1024 * 1024


def _load_core() -> ModuleType:
    location = globals().get("__file__")
    if location is None:
        import measure

        return measure
    name = "_snapd_collector_measure"
    module = sys.modules.get(name)
    if module is None:
        path = Path(location).resolve().parent / "measure.py"
        spec = importlib.util.spec_from_file_location(name, path)
        if spec is None or spec.loader is None:
            raise ImportError(f"cannot load {path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            del sys.modules[name]
            raise
    return module


core = _load_core()
parse = core.parse
validate = core.validate
validate_request_schema = core.validate_request_schema
RealLab = core.RealLab
MeasureError = core.MeasureError


class UsageError(Exception):
    pass


def read_regular(path: str | Path, limit: int) -> bytes:
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise MeasureError(f"invalid input file: {path}")
        data = source.read(limit + 1)
        if len(data) != info.st_size or len(data) > limit:
            raise MeasureError(f"input file changed: {path}")
        return data


def read_input(source: str, limit: int, stdin: BinaryIO) -> bytes:
    if source == "-":
        data = stdin.read(limit + 1)
        if not data or len(data) > limit:
            raise MeasureError("invalid standard input")
        return data
    return read_regular(source, limit)


def write_exclusive(path: Path, data: bytes) -> None:
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600
    )
    created = True
    try:
        with os.fdopen(descriptor, "wb") as target:
            os.fchmod(target.fileno(), 0o600)
            target.write(data)
            target.flush()
            os.fsync(target.fileno())
        created = False
    finally:
        if created:
            with contextlib.suppress(OSError):
                path.unlink()


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise UsageError(message)


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="cli.py", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True, parser_class=_Parser)
    check = commands.add_parser("validate", allow_abbrev=False)
    check.add_argument("--request", default="-")
    check.add_argument("--labels")
    measure = commands.add_parser("measure", allow_abbrev=False)
    measure.add_argument("--request", default="-")
    measure.add_argument("--root", default="/")
    measure.add_argument("--output")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    lab: object | None = None,
    stdin: BinaryIO | None = None,
    stdout: BinaryIO | None = None,
    stderr: BinaryIO | None = None,
) -> int:
    source = stdin if stdin is not None else sys.stdin.buffer
    out = stdout if stdout is not None else sys.stdout.buffer
    err = stderr if stderr is not None else sys.stderr.buffer
    try:
        args = _parser().parse_args(list(sys.argv[1:] if argv is None else argv))
    except UsageError as exc:
        err.write(f"cli.py: error: {exc}\n".encode())
        return 2
    try:
        raw = read_input(args.request, MAX_REQUEST, source)
        document = parse(raw)
        if args.command == "validate":
            if args.labels is not None:
                core.parse_labels(read_regular(args.labels, MAX_LABELS), document)
            result = core.canonical_json({
                "paths": len(document["paths"]),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "valid": True,
            })
        else:
            measurer = lab if lab is not None else RealLab(root=args.root)
            result = core.labels_document(measurer.measure(document))
        if args.command == "measure" and args.output is not None:
            write_exclusive(Path(args.output), result)
            result = b""
    except (ValueError, OSError) as exc:
        err.write(f"cli.py: error: {exc}\n".encode())
        return 1
    out.write(result)
    out.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
