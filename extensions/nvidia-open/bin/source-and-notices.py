#!/usr/bin/env python3

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import signal
import stat
import tarfile
import zlib
from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack, contextmanager
from os import PathLike
from pathlib import Path
from typing import BinaryIO

HERE = Path(__file__).resolve().parent
MANIFEST = HERE.parent / "manifests/nvidia-620.70.06.json"
DRIVER_VERSION = "620.70.06"
SOURCE_ARCHIVE = f"open-gpu-kernel-modules-{DRIVER_VERSION}.tar.gz"
SOURCE_SHA256 = "bc9fa156dcdc5e0ed19c3c9ea70cfe2b8c9a0fdc415426af1ba5c3a1f9a7238d"
NOTICES = (
    "NVIDIA-LICENSE",
    "NVIDIA-acknowledgements.html",
    "NVIDIA-supported-gpus-LICENSE",
    "kernel-open-COPYING",
)
PAYLOAD_FILES = NOTICES + (SOURCE_ARCHIVE,)
ENTRIES = PAYLOAD_FILES + ("SHA256SUMS",)

DOCUMENT_LIMIT = 16 * 1024
NOTICE_LIMIT = 4 << 20
SOURCE_LIMIT = 128 << 20
ARCHIVE_LIMIT = 128 << 20
DECOMPRESSED_LIMIT = SOURCE_LIMIT + len(NOTICES) * NOTICE_LIMIT + DOCUMENT_LIMIT + (1 << 20)
MEMBER_MODE = 0o644


def member_limit(name: str) -> int:
    if name == SOURCE_ARCHIVE:
        return SOURCE_LIMIT
    if name == "SHA256SUMS":
        return DOCUMENT_LIMIT
    return NOTICE_LIMIT


def repo_pins() -> dict[str, str]:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    return {
        "NVIDIA-LICENSE": manifest["vendor_archive"]["license_sha256"],
        SOURCE_ARCHIVE: SOURCE_SHA256,
    }


def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate JSON key")
    return value


def reject_constant(value: str) -> None:
    raise ValueError(f"invalid non-finite JSON value: {value}")


def load_pins_json(value: str) -> dict[str, str]:
    if len(value.encode("utf-8")) > DOCUMENT_LIMIT:
        raise ValueError("pins JSON exceeds 16 KiB")
    try:
        parsed = json.loads(value, object_pairs_hook=unique_object, parse_constant=reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("invalid pins JSON") from error
    return validate_pins(parsed)


def validate_pins(pins: object) -> dict[str, str]:
    if type(pins) is not dict or pins.keys() != set(PAYLOAD_FILES):
        raise ValueError("expected pins for exactly the five source-and-notices payload files")
    validated: dict[str, str] = {}
    for name in PAYLOAD_FILES:
        digest = pins[name]
        if type(digest) is not str or re.fullmatch(r"[0-9a-f]{64}", digest, re.ASCII) is None:
            raise ValueError(f"invalid SHA-256 pin: {name}")
        validated[name] = digest
    for name, expected in repo_pins().items():
        if validated[name] != expected:
            raise ValueError(f"repository pin SHA-256 mismatch: {name}")
    return validated


def format_sha256sums(files: dict[str, dict[str, int | str]]) -> bytes:
    return "".join(f"{files[name]['sha256']}  {name}\n" for name in PAYLOAD_FILES).encode("ascii")


def canonical_tarinfo(name: str, size: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = MEMBER_MODE
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = 0
    info.type = tarfile.REGTYPE
    return info


class BoundedOutput:
    def __init__(self, stream: BinaryIO) -> None:
        self.stream = stream
        self.digest = hashlib.sha256()
        self.size = 0

    def write(self, data: bytes) -> int:
        self.size += len(data)
        if self.size > ARCHIVE_LIMIT:
            raise ValueError("archive exceeds 128 MiB limit")
        self.digest.update(data)
        return self.stream.write(data)

    def tell(self) -> int:
        return self.size

    def flush(self) -> None:
        self.stream.flush()


class CheckedInput:
    def __init__(self, fd: int, name: str, size: int, checkpoint: Callable[[], bool]) -> None:
        self.fd = fd
        self.name = name
        self.remaining = size
        self.digest = hashlib.sha256()
        self.checkpoint = checkpoint

    def read(self, amount: int = -1) -> bytes:
        if self.remaining == 0:
            return b""
        requested = min(amount if amount >= 0 else self.remaining, self.remaining)
        result = bytearray()
        while len(result) < requested:
            self.checkpoint()
            chunk = os.read(self.fd, requested - len(result))
            if not chunk:
                raise ValueError(f"input shortened while archiving: {self.name}")
            result.extend(chunk)
            self.remaining -= len(chunk)
            self.digest.update(chunk)
        return bytes(result)


class BoundedGzipReader:
    def __init__(self, fd: int, expected_size: int) -> None:
        self.fd = fd
        self.expected_size = expected_size
        self.compressed_size = 0
        self.decompressed_size = 0
        self.compressed_digest = hashlib.sha256()
        self.decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self.buffer = bytearray()
        self.header_checked = False

    def _read_compressed(self, amount: int = 1 << 16) -> bytes:
        chunk = os.read(self.fd, amount)
        if not chunk:
            return b""
        self.compressed_size += len(chunk)
        if self.compressed_size > ARCHIVE_LIMIT:
            raise ValueError("archive exceeds 128 MiB limit")
        self.compressed_digest.update(chunk)
        return chunk

    def _ensure_header(self) -> bytes:
        header = bytearray()
        while len(header) < 10:
            chunk = self._read_compressed(10 - len(header))
            if not chunk:
                raise ValueError("truncated gzip header")
            header.extend(chunk)
        if header[:8] != b"\x1f\x8b\x08\x00\x00\x00\x00\x00":
            raise ValueError("noncanonical gzip header")
        if header[8] not in (0x00, 0x02) or header[9] not in (0x03, 0xff):
            raise ValueError("noncanonical gzip header")
        self.header_checked = True
        return bytes(header)

    def _fill(self, target: int) -> None:
        pending = b""
        if not self.header_checked:
            pending = self._ensure_header()
        while len(self.buffer) < target:
            if self.decompressor.eof:
                break
            if pending:
                raw = pending
                pending = b""
            else:
                raw = self._read_compressed()
                if not raw:
                    break
            try:
                data = self.decompressor.decompress(raw, DECOMPRESSED_LIMIT - self.decompressed_size + 1)
            except zlib.error as error:
                raise ValueError("corrupt gzip stream") from error
            if self.decompressor.unconsumed_tail:
                raise ValueError("decompressed archive exceeds safety limit")
            self.decompressed_size += len(data)
            if self.decompressed_size > DECOMPRESSED_LIMIT:
                raise ValueError("decompressed archive exceeds safety limit")
            self.buffer.extend(data)
            if self.decompressor.eof:
                tail = self.decompressor.flush()
                self.decompressed_size += len(tail)
                if self.decompressed_size > DECOMPRESSED_LIMIT:
                    raise ValueError("decompressed archive exceeds safety limit")
                self.buffer.extend(tail)
                break

    def read_exact(self, size: int) -> bytes:
        if size == 0:
            return b""
        self._fill(size)
        if len(self.buffer) < size:
            raise ValueError("archive is truncated")
        out = bytes(self.buffer[:size])
        del self.buffer[:size]
        return out

    def finish(self) -> None:
        self._fill(1)
        if self.buffer:
            raise ValueError("archive has trailing tar bytes")
        if not self.decompressor.eof:
            raise ValueError("truncated gzip stream")
        if self.decompressor.unused_data or self._read_compressed(1):
            raise ValueError("trailing bytes after gzip stream")
        if self.compressed_size != self.expected_size:
            raise ValueError("archive size changed while verifying")


@contextmanager
def cancellation_checkpoint(*, restore_handlers: bool) -> Iterator[Callable[[], bool]]:
    requested = None

    def record(signum: int, _frame: object) -> None:
        nonlocal requested
        if requested is None:
            requested = signum

    def checkpoint() -> bool:
        if (signum := requested) is not None:
            raise SystemExit(128 + signum)
        return True

    with ExitStack() as handlers:
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous = signal.signal(signum, record)
            if restore_handlers:
                handlers.callback(signal.signal, signum, previous)
        yield checkpoint


def open_output_parent(path: str | PathLike[str]) -> tuple[int, str]:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw or raw.endswith("/"):
        raise ValueError("output must name a file in a private parent directory")
    parent_name, basename = os.path.split(raw)
    if not basename or basename in (".", ".."):
        raise ValueError("output basename must not be empty, dot, or dot-dot")
    parent_fd = os.open(parent_name or ".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    return parent_fd, basename


def parse_file_arguments(file_arguments: Sequence[str]) -> dict[str, Path]:
    supplied: dict[str, Path] = {}
    for argument in file_arguments:
        if "=" not in argument:
            raise ValueError("files must use NAME=PATH")
        name, path = argument.split("=", 1)
        if name not in PAYLOAD_FILES or name in supplied or not path:
            raise ValueError(f"unexpected or duplicate input file: {name}")
        supplied[name] = Path(path)
    missing = [name for name in PAYLOAD_FILES if name not in supplied]
    if missing:
        raise ValueError(f"missing required input: {', '.join(missing)}")
    return supplied


def build(
    output: str | PathLike[str],
    expected_pins: dict[str, str],
    *,
    file_arguments: Sequence[str] | None = None,
    input_dir: str | PathLike[str] | None = None,
    checkpoint: Callable[[], bool] = lambda: True,
) -> dict[str, object]:
    checkpoint()
    pins = validate_pins(expected_pins)
    if (file_arguments is None) == (input_dir is None):
        raise ValueError("specify exactly one of input_dir or file_arguments")
    supplied: dict[str, Path] | None = None
    if file_arguments is not None:
        supplied = parse_file_arguments(file_arguments)

    input_dir_fd = None
    parent_fd = None
    output_fd = None
    output_name = ""
    complete = False
    try:
        if input_dir is not None:
            try:
                input_dir_fd = os.open(input_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            except OSError as error:
                raise ValueError("input_dir must be a real directory") from error
            present = set(os.listdir(input_dir_fd))
            missing = [name for name in PAYLOAD_FILES if name not in present]
            if missing:
                raise ValueError(f"missing required input: {', '.join(missing)}")
            extra = sorted(present - set(PAYLOAD_FILES))
            if extra:
                raise ValueError(f"unexpected input entry: {', '.join(extra)}")

        parent_fd, output_name = open_output_parent(output)
        parent = os.fstat(parent_fd)
        if parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700:
            raise ValueError("output parent must be an owned mode-0700 directory")
        if input_dir_fd is not None:
            in_stat = os.fstat(input_dir_fd)
            if (in_stat.st_dev, in_stat.st_ino) == (parent.st_dev, parent.st_ino):
                raise ValueError("output parent must differ from input directory")

        checkpoint()
        output_fd = os.open(output_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                            0o600, dir_fd=parent_fd)
        output_stat = os.fstat(output_fd)
        if not stat.S_ISREG(output_stat.st_mode) or output_stat.st_nlink != 1:
            raise ValueError("created archive is not a private regular file")

        files: dict[str, dict[str, int | str]] = {}
        with os.fdopen(output_fd, "wb", closefd=False) as stream:
            bounded = BoundedOutput(stream)
            with gzip.GzipFile(filename="", mode="wb", fileobj=bounded,
                               compresslevel=9, mtime=0) as gz:
                with tarfile.open(fileobj=gz, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
                    for name in PAYLOAD_FILES:
                        checkpoint()
                        try:
                            if input_dir_fd is not None:
                                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                             dir_fd=input_dir_fd)
                            else:
                                assert supplied is not None
                                fd = os.open(supplied[name], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                        except OSError as error:
                            raise ValueError(f"cannot safely open input: {name}") from error
                        try:
                            before = os.fstat(fd)
                            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                                raise ValueError(f"input must be a regular unlinked file: {name}")
                            if not 0 < before.st_size <= member_limit(name):
                                raise ValueError(f"invalid input size: {name}")
                            source = CheckedInput(fd, name, before.st_size, checkpoint)
                            archive.addfile(canonical_tarinfo(name, before.st_size), source)
                            after = os.fstat(fd)
                            if (source.remaining or after.st_nlink != 1
                                    or before.st_dev != after.st_dev or before.st_ino != after.st_ino
                                    or before.st_size != after.st_size
                                    or before.st_mtime_ns != after.st_mtime_ns
                                    or before.st_ctime_ns != after.st_ctime_ns):
                                raise ValueError(f"input changed while archiving: {name}")
                            actual_sha = source.digest.hexdigest()
                            if actual_sha != pins[name]:
                                raise ValueError(f"input SHA-256 mismatch: {name}")
                            files[name] = {"size": before.st_size, "sha256": actual_sha}
                        finally:
                            os.close(fd)
                    sha256sums_bytes = format_sha256sums(files)
                    archive.addfile(
                        canonical_tarinfo("SHA256SUMS", len(sha256sums_bytes)),
                        io.BytesIO(sha256sums_bytes),
                    )
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(parent_fd)
        result: dict[str, object] = {
            "archive_size": bounded.size,
            "archive_sha256": bounded.digest.hexdigest(),
            "sha256sums_sha256": hashlib.sha256(sha256sums_bytes).hexdigest(),
            "files": files,
        }
        complete = checkpoint()
        return result
    finally:
        with ExitStack() as descriptors:
            if input_dir_fd is not None:
                descriptors.callback(os.close, input_dir_fd)
            if parent_fd is not None:
                descriptors.callback(os.close, parent_fd)
            if output_fd is not None:
                descriptors.callback(os.close, output_fd)
                if not complete and parent_fd is not None:
                    try:
                        os.unlink(output_name, dir_fd=parent_fd)
                        os.fsync(parent_fd)
                    except FileNotFoundError:
                        pass


def verify(
    archive: str | PathLike[str],
    *,
    expected_pins: dict[str, str] | None = None,
) -> dict[str, object]:
    pins = validate_pins(expected_pins) if expected_pins is not None else None
    try:
        fd = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise ValueError("cannot safely open archive") from error
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("archive must be a regular unlinked file")
        if not 0 < before.st_size <= ARCHIVE_LIMIT:
            raise ValueError("archive size is out of bounds")
        reader = BoundedGzipReader(fd, before.st_size)
        tar_pos = 0
        files: dict[str, dict[str, int | str]] = {}
        sha256sums_bytes = b""

        def read_tar(size: int) -> bytes:
            nonlocal tar_pos
            data = reader.read_exact(size)
            tar_pos += size
            return data

        for name in ENTRIES:
            header = read_tar(tarfile.BLOCKSIZE)
            try:
                member = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
            except (tarfile.HeaderError, UnicodeError) as error:
                raise ValueError(f"invalid tar header: {name}") from error
            if not 0 < member.size <= member_limit(name):
                raise ValueError(f"invalid member size: {name}")
            expected_header = canonical_tarinfo(name, member.size).tobuf(tarfile.USTAR_FORMAT)
            if header != expected_header:
                raise ValueError(f"noncanonical tar header: {name}")
            if name == "SHA256SUMS":
                sha256sums_bytes = read_tar(member.size)
            else:
                remaining = member.size
                digest = hashlib.sha256()
                while remaining:
                    chunk = read_tar(min(remaining, 1 << 20))
                    digest.update(chunk)
                    remaining -= len(chunk)
                files[name] = {"size": member.size, "sha256": digest.hexdigest()}
            padding = (-member.size) % tarfile.BLOCKSIZE
            if padding and any(read_tar(padding)):
                raise ValueError(f"noncanonical member padding: {name}")

        end = 2 * tarfile.BLOCKSIZE
        end += -(tar_pos + end) % tarfile.RECORDSIZE
        trailer = read_tar(end)
        if any(trailer[:tarfile.BLOCKSIZE]):
            try:
                extra = tarfile.TarInfo.frombuf(trailer[:tarfile.BLOCKSIZE], "utf-8", "strict")
            except (tarfile.HeaderError, UnicodeError) as error:
                raise ValueError("archive has a noncanonical ending") from error
            raise ValueError(f"unexpected extra member: {extra.name}")
        if any(trailer):
            raise ValueError("archive has a noncanonical ending")
        reader.finish()

        after = os.fstat(fd)
        if (after.st_nlink != 1 or before.st_dev != after.st_dev or before.st_ino != after.st_ino
                or before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns):
            raise ValueError("archive changed while verifying")
    finally:
        os.close(fd)

    if sha256sums_bytes != format_sha256sums(files):
        raise ValueError("SHA256SUMS does not match archive members")
    for name, expected in repo_pins().items():
        if files[name]["sha256"] != expected:
            raise ValueError(f"repository pin SHA-256 mismatch: {name}")
    if pins is not None:
        for name in PAYLOAD_FILES:
            if files[name]["sha256"] != pins[name]:
                raise ValueError(f"pin SHA-256 mismatch: {name}")
    return {
        "archive_size": reader.compressed_size,
        "archive_sha256": reader.compressed_digest.hexdigest(),
        "sha256sums_sha256": hashlib.sha256(sha256sums_bytes).hexdigest(),
        "files": files,
    }


def main(*, standalone: bool = False) -> None:
    parser = argparse.ArgumentParser(
        description="Build or verify a deterministic NVIDIA source-and-notices companion archive"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    build_parser = subparsers.add_parser("build")
    build_parser.add_argument("--output", required=True)
    build_parser.add_argument("--pins-json", required=True)
    source_group = build_parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument("--input-dir")
    source_group.add_argument("--file", action="append")

    verify_parser = subparsers.add_parser("verify")
    verify_parser.add_argument("--archive", required=True)
    verify_parser.add_argument("--pins-json")

    args = parser.parse_args()
    with cancellation_checkpoint(restore_handlers=not standalone) as checkpoint:
        try:
            if args.command == "build":
                pins = load_pins_json(args.pins_json)
                result = build(
                    args.output,
                    pins,
                    file_arguments=args.file,
                    input_dir=args.input_dir,
                    checkpoint=checkpoint,
                )
            else:
                pins = load_pins_json(args.pins_json) if args.pins_json is not None else None
                result = verify(
                    args.archive,
                    expected_pins=pins,
                )
            print(json.dumps(result, sort_keys=True, separators=(",", ":")), flush=True)
        except (OSError, ValueError) as error:
            parser.error(str(error))
        else:
            if standalone:
                for signum in (signal.SIGINT, signal.SIGTERM):
                    signal.signal(signum, signal.SIG_IGN)


if __name__ == "__main__":
    main(standalone=True)
