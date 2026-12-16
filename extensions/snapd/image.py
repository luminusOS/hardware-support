"""Deterministic SquashFS construction for the experimental snapd producer.

The tree is serialised as a TAR/PAX stream that is piped straight into
``mksquashfs``; no staging tree or intermediate archive is written to disk.
The finished image is listed back with ``unsquashfs -pf`` and compared with
the requested entries before it is published.
"""

import contextlib
import hashlib
import os
import re
import shutil
import struct
import subprocess
import tempfile
import threading
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

MKSQUASHFS = "/usr/bin/mksquashfs"
UNSQUASHFS = "/usr/bin/unsquashfs"
TOOL_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}

FORBIDDEN_NAMES = frozenset({"snappy.pp.bz2"})
MAX_FILE_SIZE = 128 * 1024 * 1024
MAX_TOTAL_SIZE = 256 * 1024 * 1024
MAX_ENTRIES = 100_000
MAX_LISTING = 2 * MAX_TOTAL_SIZE
TOOL_TIMEOUT = 900

CAPABILITY_XATTR = "security.capability"
SELINUX_XATTR = "security.selinux"
VFS_CAP_REVISION_2 = 0x02000000

_PATH_PART = re.compile(r"[A-Za-z0-9_+.,@:=~-]+\Z")
_TARGET = re.compile(r"[A-Za-z0-9_+.,@:=~/-]+\Z")
_FILECAPS = re.compile(r"0x[0-9a-f]{8}\Z")
_SELINUX = re.compile(
    r"[a-z_][a-z0-9_]*:[a-z_][a-z0-9_]*:[a-z_][a-z0-9_]*:(?P<level>[^:].*)\Z"
)
_SENSITIVITY = re.compile(r"s(0|[1-9][0-9]?)\Z")
_CATEGORY = re.compile(r"c(0|[1-9][0-9]{0,3})(?:\.c(0|[1-9][0-9]{0,3}))?\Z")
_DATA_MARKER = b"#\n# START OF DATA - DO NOT MODIFY\n#\n"
_KINDS = ("directory", "file", "symlink")


class ImageError(ValueError):
    pass


@dataclass(frozen=True)
class Entry:
    path: str
    kind: str
    mode: int
    uid: int
    gid: int
    content: bytes = b""
    target: str = ""
    filecaps: str | None = None
    selinux: str | None = None


class SquashBackend(Protocol):
    def create(self, chunks: Iterable[bytes], output: Path) -> None: ...

    def pseudo(self, image: Path) -> bytes: ...


def capability_xattr(filecaps: str) -> bytes:
    if type(filecaps) is not str or not _FILECAPS.fullmatch(filecaps):
        raise ImageError("invalid file capabilities")
    permitted = int(filecaps, 16)
    if permitted == 0:
        raise ImageError("empty file capabilities")
    return struct.pack("<IIIII", VFS_CAP_REVISION_2, permitted, 0, 0, 0)


def _parse_level(text: str) -> tuple[int, frozenset[int]]:
    sensitivity, separator, categories = text.partition(":")
    match = _SENSITIVITY.fullmatch(sensitivity)
    if match is None:
        raise ImageError("invalid SELinux sensitivity")
    members: set[int] = set()
    if separator:
        previous_end = -1
        for item in categories.split(","):
            category = _CATEGORY.fullmatch(item)
            if category is None:
                raise ImageError("invalid SELinux category")
            start = int(category.group(1))
            end = int(category.group(2)) if category.group(2) is not None else start
            if end < start or start <= previous_end:
                raise ImageError("unordered or overlapping SELinux categories")
            members.update(range(start, end + 1))
            previous_end = end
    return int(match.group(1)), frozenset(members)


def validate_selinux_context(context: str) -> str:
    if (
        type(context) is not str
        or len(context) > 255
        or not context.isascii()
        or (match := _SELINUX.fullmatch(context)) is None
    ):
        raise ImageError("invalid SELinux context")
    bounds = match.group("level").split("-")
    if len(bounds) > 2:
        raise ImageError("invalid SELinux level")
    low_sensitivity, low_categories = _parse_level(bounds[0])
    if len(bounds) == 2:
        high_sensitivity, high_categories = _parse_level(bounds[1])
        if low_sensitivity > high_sensitivity or not low_categories <= high_categories:
            raise ImageError("SELinux high level does not dominate the low level")
    return context


def validate_entries(entries: Sequence[Entry]) -> None:
    if not entries or len(entries) > MAX_ENTRIES:
        raise ImageError("invalid entry count")
    kinds: dict[str, str] = {}
    total = 0
    previous = ""
    for entry in entries:
        if type(entry) is not Entry:
            raise ImageError("invalid entry")
        path = entry.path
        if type(path) is not str or not path or len(path) > 4096:
            raise ImageError("invalid path")
        parts = path.split("/")
        if (
            parts[0] != "usr"
            or any(part in {".", ".."} or not _PATH_PART.fullmatch(part) for part in parts)
            or any(len(part) > 255 for part in parts)
        ):
            raise ImageError(f"invalid path: {path}")
        if path <= previous:
            raise ImageError(f"unordered or duplicate path: {path}")
        previous = path
        if parts[-1] in FORBIDDEN_NAMES:
            raise ImageError(f"forbidden path: {path}")
        if len(parts) > 1 and kinds.get("/".join(parts[:-1])) != "directory":
            raise ImageError(f"missing directory parent: {path}")
        if entry.kind not in _KINDS:
            raise ImageError(f"invalid kind: {path}")
        for name, maximum in (("mode", 0o7777), ("uid", 2**32 - 1), ("gid", 2**32 - 1)):
            value = getattr(entry, name)
            if type(value) is not int or not 0 <= value <= maximum:
                raise ImageError(f"invalid {name}: {path}")
        if type(entry.content) is not bytes or type(entry.target) is not str:
            raise ImageError(f"invalid payload: {path}")
        if entry.kind == "file":
            if entry.target or len(entry.content) > MAX_FILE_SIZE:
                raise ImageError(f"invalid file payload: {path}")
            total += len(entry.content)
        else:
            if entry.content:
                raise ImageError(f"unexpected content: {path}")
            if (entry.kind == "symlink") != bool(entry.target):
                raise ImageError(f"invalid symlink target: {path}")
            if entry.target and (
                len(entry.target) > 4095 or not _TARGET.fullmatch(entry.target)
            ):
                raise ImageError(f"invalid symlink target: {path}")
        if entry.filecaps is not None:
            if entry.kind != "file":
                raise ImageError(f"file capabilities on non-file: {path}")
            capability_xattr(entry.filecaps)
        if entry.selinux is not None:
            validate_selinux_context(entry.selinux)
        kinds[path] = entry.kind
    if total > MAX_TOTAL_SIZE:
        raise ImageError("payload too large")
    if kinds.get("usr") != "directory":
        raise ImageError("missing usr directory")


def _xattrs(entry: Entry) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    if entry.filecaps is not None:
        result[CAPABILITY_XATTR] = capability_xattr(entry.filecaps)
    if entry.selinux is not None:
        result[SELINUX_XATTR] = entry.selinux.encode("ascii") + b"\0"
    return result


def _pax_record(key: str, value: bytes) -> bytes:
    body = b" " + key.encode("ascii") + b"=" + value + b"\n"
    length = len(body)
    while True:
        record = str(length).encode("ascii") + body
        if len(record) == length:
            return record
        length = len(record)


def _header(name: bytes, size: int, mode: int, uid: int, gid: int, typeflag: bytes,
            link: bytes = b"") -> bytes:
    block = bytearray(512)
    block[0:len(name[:100])] = name[:100]
    block[100:108] = b"%07o\0" % mode
    block[108:116] = b"%07o\0" % min(uid, 0o7777777)
    block[116:124] = b"%07o\0" % min(gid, 0o7777777)
    block[124:136] = b"%011o\0" % size
    block[136:148] = b"%011o\0" % 0
    block[148:156] = b" " * 8
    block[156:157] = typeflag
    block[157:157 + len(link[:100])] = link[:100]
    block[257:263] = b"ustar\0"
    block[263:265] = b"00"
    block[148:156] = b"%06o\0 " % sum(block)
    return bytes(block)


def _padding(size: int) -> bytes:
    return b"\0" * (-size % 512)


def tar_stream(entries: Sequence[Entry]) -> Iterator[bytes]:
    validate_entries(entries)
    return _tar_chunks(tuple(entries))


def _tar_chunks(entries: Sequence[Entry]) -> Iterator[bytes]:
    for entry in entries:
        name = entry.path.encode("ascii")
        link = entry.target.encode("ascii")
        records = []
        if len(name) > 100:
            records.append(_pax_record("path", name))
        if len(link) > 100:
            records.append(_pax_record("linkpath", link))
        for key, value in (("uid", entry.uid), ("gid", entry.gid)):
            if value > 0o7777777:
                records.append(_pax_record(key, str(value).encode("ascii")))
        for key, value in sorted(_xattrs(entry).items()):
            records.append(_pax_record(f"SCHILY.xattr.{key}", value))
        if records:
            extended = b"".join(records)
            yield _header(b"PaxHeader/x", len(extended), 0o644, 0, 0, b"x")
            yield extended + _padding(len(extended))
        typeflag = {"directory": b"5", "file": b"0", "symlink": b"2"}[entry.kind]
        size = len(entry.content)
        yield _header(name, size, entry.mode, entry.uid, entry.gid, typeflag, link)
        if size:
            yield entry.content + _padding(size)
    yield b"\0" * 1024


class _Pseudo:
    __slots__ = ("gid", "kind", "mode", "offset", "size", "target", "uid", "xattrs")

    def __init__(self, kind: str, mode: int, uid: int, gid: int) -> None:
        self.kind = kind
        self.mode = mode
        self.uid = uid
        self.gid = gid
        self.target = ""
        self.size = 0
        self.offset = 0
        self.xattrs: dict[str, bytes] = {}


def _unescape(value: bytes) -> bytes:
    if not value.startswith(b"0t"):
        raise ImageError("unsupported xattr encoding")
    result = bytearray()
    index = 2
    while index < len(value):
        byte = value[index]
        if byte == 0x5C:
            digits = value[index + 1:index + 4]
            if len(digits) != 3 or any(not 0x30 <= d <= 0x37 for d in digits):
                raise ImageError("invalid xattr escape")
            number = int(digits, 8)
            if number > 255:
                raise ImageError("invalid xattr escape")
            result.append(number)
            index += 4
        else:
            result.append(byte)
            index += 1
    return bytes(result)


def parse_pseudo(raw: bytes) -> tuple[dict[str, _Pseudo], bytes]:
    head, separator, data = raw.partition(_DATA_MARKER)
    if not separator:
        raise ImageError("listing has no data marker")
    records: dict[str, _Pseudo] = {}
    last: _Pseudo | None = None
    for line in head.split(b"\n"):
        if not line:
            continue
        try:
            text = line.decode("ascii")
        except UnicodeDecodeError:
            raise ImageError("non-ASCII listing line") from None
        fields = text.split(" ", 2)
        if len(fields) == 3 and fields[1] == "x":
            key, equals, value = fields[2].partition("=")
            if last is None or not equals or key in last.xattrs:
                raise ImageError("invalid xattr line")
            last.xattrs[key] = _unescape(value.encode("ascii"))
            continue
        tokens = text.split(" ")
        if len(tokens) < 6 or tokens[0] in records:
            raise ImageError("invalid listing line")
        name, kind, stamp = tokens[:3]
        try:
            mode, uid, gid = int(tokens[3], 8), int(tokens[4]), int(tokens[5])
        except ValueError:
            raise ImageError("invalid listing numbers") from None
        if stamp != "0":
            raise ImageError(f"non-deterministic timestamp: {name}")
        record = _Pseudo(kind, mode, uid, gid)
        if kind == "D" and len(tokens) == 6:
            pass
        elif kind == "S" and len(tokens) == 7:
            record.target = tokens[6]
        elif kind == "R" and len(tokens) == 9:
            try:
                record.size, record.offset = int(tokens[6]), int(tokens[7])
            except ValueError:
                raise ImageError("invalid file extent") from None
        else:
            raise ImageError(f"unsupported listing entry: {name}")
        records[name] = record
        last = record
    return records, data


def verify_listing(raw: bytes, entries: Sequence[Entry]) -> None:
    validate_entries(entries)
    records, data = parse_pseudo(raw)
    root = records.pop("/", None)
    if root is None or (root.kind, root.mode, root.uid, root.gid, root.xattrs) != (
        "D", 0o755, 0, 0, {}
    ):
        raise ImageError("invalid root directory")
    expected_paths = {entry.path for entry in entries}
    if set(records) != expected_paths:
        extra = sorted(set(records) - expected_paths)
        missing = sorted(expected_paths - set(records))
        raise ImageError(f"entry set differs: extra={extra[:3]} missing={missing[:3]}")
    if any(name.rsplit("/", 1)[-1] in FORBIDDEN_NAMES for name in records):
        raise ImageError("forbidden entry present in image")
    payload_end = 0
    for entry in entries:
        record = records[entry.path]
        expected_kind = {"directory": "D", "file": "R", "symlink": "S"}[entry.kind]
        if (record.kind, record.mode, record.uid, record.gid) != (
            expected_kind, entry.mode, entry.uid, entry.gid
        ):
            raise ImageError(f"metadata differs: {entry.path}")
        if record.xattrs != _xattrs(entry):
            raise ImageError(f"xattrs differ: {entry.path}")
        if entry.kind == "symlink" and record.target != entry.target:
            raise ImageError(f"symlink target differs: {entry.path}")
        if entry.kind == "file":
            end = record.offset + record.size
            if (
                record.size != len(entry.content)
                or end > len(data)
                or hashlib.sha256(data[record.offset:end]).digest()
                != hashlib.sha256(entry.content).digest()
            ):
                raise ImageError(f"content differs: {entry.path}")
            payload_end = max(payload_end, end)
    if payload_end != len(data):
        raise ImageError("unexpected trailing image data")


def _file_digest(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
            size += len(block)
    return digest.hexdigest(), size


class SystemSquashBackend:
    def __init__(self, mksquashfs: str = MKSQUASHFS, unsquashfs: str = UNSQUASHFS) -> None:
        self.mksquashfs = mksquashfs
        self.unsquashfs = unsquashfs

    def create(self, chunks: Iterable[bytes], output: Path) -> None:
        if output.exists() or output.is_symlink():
            raise ImageError("image path already exists")
        argv = [
            self.mksquashfs, "-", str(output), "-tar", "-quiet", "-no-progress",
            "-noappend", "-exit-on-error", "-comp", "zstd", "-repro-time", "0",
            "-default-uid", "0", "-default-gid", "0", "-default-mode", "0755",
        ]
        process = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE, env=TOOL_ENV,
        )
        assert process.stdin is not None and process.stderr is not None
        captured = bytearray()

        def drain() -> None:
            assert process.stderr is not None
            for block in iter(lambda: process.stderr.read(4096), b""):
                if len(captured) < 4096:
                    captured.extend(block[: 4096 - len(captured)])

        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        timer = threading.Timer(TOOL_TIMEOUT, process.kill)
        timer.start()
        failed = False
        try:
            try:
                for chunk in chunks:
                    process.stdin.write(chunk)
                process.stdin.close()
            except BrokenPipeError:
                failed = True
            status = process.wait()
        except BaseException:
            process.kill()
            process.wait()
            raise
        finally:
            timer.cancel()
            reader.join(5)
            process.stderr.close()
            if not process.stdin.closed:
                with contextlib.suppress(BrokenPipeError):
                    process.stdin.close()
        if failed or status != 0:
            detail = bytes(captured).decode("ascii", "replace").strip()
            raise ImageError(f"mksquashfs failed ({status}): {detail}")

    def pseudo(self, image: Path) -> bytes:
        process = subprocess.Popen(
            [self.unsquashfs, "-no-progress", "-pf", "-", str(image)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env=TOOL_ENV,
        )
        assert process.stdout is not None
        timer = threading.Timer(TOOL_TIMEOUT, process.kill)
        timer.start()
        try:
            output = process.stdout.read(MAX_LISTING + 1)
            if len(output) > MAX_LISTING:
                process.kill()
                raise ImageError("image listing too large")
            status = process.wait()
        except BaseException:
            process.kill()
            process.wait()
            raise
        finally:
            timer.cancel()
            process.stdout.close()
        if status != 0:
            raise ImageError(f"unsquashfs failed ({status})")
        return output


def build_image(entries: Sequence[Entry], output: Path,
                *, backend: SquashBackend | None = None) -> dict[str, str | int]:
    entries = tuple(entries)
    validate_entries(entries)
    output = Path(output)
    if not output.parent.is_dir():
        raise ImageError("output directory does not exist")
    backend = backend if backend is not None else SystemSquashBackend()
    work = Path(tempfile.mkdtemp(prefix=".snapd-image.", dir=output.parent))
    try:
        image = work / "image.raw"
        backend.create(tar_stream(entries), image)
        verify_listing(backend.pseudo(image), entries)
        os.chmod(image, 0o600)
        digest, size = _file_digest(image)
        try:
            os.link(image, output, follow_symlinks=False)
        except FileExistsError:
            raise ImageError("image path already exists") from None
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return {"sha256": digest, "size": size}
