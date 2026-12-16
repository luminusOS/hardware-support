"""Experimental, unpublished snapd sysext producer.

Subcommands: ``measurement-request``, ``export-policy`` and ``build``. RPMs are
authenticated against the Fedora key and inspected without running scriptlets;
nothing is installed and no network is used.
"""

import argparse
import bz2
import contextlib
import dataclasses
import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from types import ModuleType
from typing import Any, BinaryIO, NoReturn, Protocol


def _sibling(name: str) -> ModuleType:
    module_name = f"_snapd_producer_{name}"
    module = sys.modules.get(module_name)
    if module is None:
        path = Path(__file__).resolve().parent / f"{name}.py"
        spec = importlib.util.spec_from_file_location(module_name, path)
        if spec is None or spec.loader is None:
            raise ImportError(f"cannot load {path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            del sys.modules[module_name]
            raise
    return module


image = _sibling("image")
release = _sibling("release")

RPM_NAMES = ("snap-confine", "snapd", "snapd-selinux")
RPM_NEVRAS = {
    "snap-confine": "snap-confine-0:2.77.1-0.fc45.x86_64",
    "snapd": "snapd-0:2.77.1-0.fc45.x86_64",
    "snapd-selinux": "snapd-selinux-0:2.77.1-0.fc45.noarch",
}
FEDORA_FINGERPRINT = "4f50a6114cd5c6976a7f1179655a4b02f577861e"
RELEASE_PARENT = "usr/lib/extension-release.d"
RELEASE_PATH = "usr/lib/extension-release.d/extension-release.luminusos-snapd"
DAEMON = "usr/libexec/snapd/snapd"
CONFINE = "usr/libexec/snapd/snap-confine"
FILECAPS = "0x012c000f"
POLICY_NAME = "snappy.pp.bz2"
POLICY_DIRECTORY = "usr/share/selinux/packages/"
IMAGE_NAME = "luminusos-snapd.raw"
INVENTORY_NAME = "inventory.json"

MAX_POLICY = 8 * 1024 * 1024
MAX_RPM = 256 * 1024 * 1024
MAX_PAYLOAD = 512 * 1024 * 1024
MAX_SMALL_INPUT = 1024 * 1024
MAX_PATHS = 100_000
TOOL_TIMEOUT = 900
RPMFILE_GHOST = 64
RPM_DIGEST_SHA256 = 8

FILE_QUERY = (
    "[%{FILENAMES}\t%{FILEMODES}\t%{FILEUSERNAME}\t%{FILEGROUPNAME}\t"
    "%{FILEFLAGS}\t%{FILELINKTOS}\t%{FILESIZES}\t%{FILEDIGESTS}\n]"
)
RPM = "/usr/bin/rpm"
RPMKEYS = "/usr/bin/rpmkeys"
RPM2CPIO = "/usr/bin/rpm2cpio"

HASH = re.compile(r"[0-9a-f]{64}\Z")
PATH_PART = re.compile(r"[A-Za-z0-9_+.,@:=~-]+\Z")
FILECAPS_VALUE = re.compile(r"0x[0-9a-f]{8}\Z")
_HEX_FIELDS = re.compile(rb"[0-9A-Fa-f]{104}\Z")
REQUEST_FIELDS = frozenset(
    {"version", "os_release_sha256", "rpms", "policy_sha256", "paths", "generated"}
)
RECORD_FIELDS = frozenset({"path", "type", "mode", "uid", "gid", "filecaps"})


class ProducerError(ValueError):
    pass


class UsageError(Exception):
    pass


def masked_path(path: str) -> bool:
    return path == "usr/share/rpm" or path.startswith("usr/share/rpm/")


def canonical_json(value: object) -> bytes:
    return (
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        ).encode("ascii")
        + b"\n"
    )


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ProducerError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(name: str) -> NoReturn:
    raise ProducerError(f"invalid JSON constant: {name}")


def parse_json(data: bytes | str) -> object:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ProducerError("invalid JSON") from exc


def _is_hash(value: object) -> bool:
    return type(value) is str and HASH.fullmatch(value) is not None


def validate_request_schema(data: object) -> None:
    if type(data) is not dict or set(data) != REQUEST_FIELDS:
        raise ValueError("invalid request fields")
    if type(data["version"]) is not int or data["version"] != 1:
        raise ValueError("invalid version")
    for name in ("os_release_sha256", "policy_sha256"):
        if not _is_hash(data[name]):
            raise ValueError(f"invalid {name}")
    rpms = data["rpms"]
    if type(rpms) is not dict or set(rpms) != set(RPM_NAMES):
        raise ValueError("invalid RPM set")
    if not all(_is_hash(value) for value in rpms.values()):
        raise ValueError("invalid RPM digest")
    if type(data["generated"]) is not list or data["generated"] != [RELEASE_PATH]:
        raise ValueError("invalid generated paths")
    paths = data["paths"]
    if type(paths) is not list or not paths or len(paths) > MAX_PATHS:
        raise ValueError("invalid paths")
    seen: dict[str, str] = {}
    previous = ""
    for item in paths:
        if type(item) is not dict or set(item) != RECORD_FIELDS:
            raise ValueError("invalid path record")
        path = item["path"]
        if type(path) is not str or not path or len(path) > 4096:
            raise ValueError("invalid path")
        parts = path.split("/")
        if (
            parts[0] != "usr"
            or PurePosixPath(path).as_posix() != path
            or any(
                len(part) > 255 or part in {".", ".."} or not PATH_PART.fullmatch(part)
                for part in parts
            )
            or path <= previous
        ):
            raise ValueError("invalid or unordered path")
        previous = path
        if parts[-1] == POLICY_NAME or masked_path(path) or path == RELEASE_PATH:
            raise ValueError("path excluded from the extension")
        if len(parts) > 1 and seen.get("/".join(parts[:-1])) != "directory":
            raise ValueError("missing canonical directory parent")
        kind = item["type"]
        if type(kind) is not str or kind not in ("directory", "file", "symlink", "absent"):
            raise ValueError("invalid path type")
        if kind == "absent":
            if path != RELEASE_PARENT or any(
                item[key] is not None for key in ("mode", "uid", "gid", "filecaps")
            ):
                raise ValueError("invalid absent path")
        else:
            if path == RELEASE_PARENT:
                raise ValueError("generated parent must be absent")
            mode = item["mode"]
            if type(mode) is not int or not 0 <= mode <= 0o777:
                raise ValueError("invalid mode")
            if kind == "symlink" and mode != 0o777:
                raise ValueError("invalid symlink mode")
            for key in ("uid", "gid"):
                if type(item[key]) is not int or item[key] != 0:
                    raise ValueError(f"invalid {key}")
            caps = item["filecaps"]
            if caps is not None and not (
                path == CONFINE and kind == "file" and caps == FILECAPS
            ):
                raise ValueError("invalid file capabilities")
        seen[path] = kind
    if seen.get("usr") != "directory" or seen.get(RELEASE_PARENT) != "absent":
        raise ValueError("missing required paths")
    by_path = {item["path"]: item for item in paths}
    for required in (DAEMON, CONFINE):
        record = by_path.get(required)
        if record is None or record["type"] != "file" or record["mode"] != 0o755:
            raise ValueError("missing or invalid executable")
    if by_path[CONFINE]["filecaps"] != FILECAPS:
        raise ValueError("missing file capabilities")


def parse_request(data: bytes | str) -> dict[str, object]:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    document = parse_json(raw)
    validate_request_schema(document)
    if canonical_json(document) != raw:
        raise ProducerError("request is not canonical")
    assert isinstance(document, dict)
    return document


def policy_metadata(compressed: bytes, *, max_size: int = MAX_POLICY) -> dict[str, str | int]:
    if type(max_size) is not int or max_size <= 0:
        raise ValueError("invalid policy size limit")
    if type(compressed) is not bytes or not compressed or len(compressed) > MAX_POLICY:
        raise ValueError("invalid compressed policy size")
    decoder = bz2.BZ2Decompressor()
    try:
        policy = decoder.decompress(compressed, max_length=max_size + 1)
    except (OSError, EOFError, ValueError) as exc:
        raise ValueError("invalid compressed policy") from exc
    if len(policy) > max_size or not decoder.eof or decoder.unused_data or not policy:
        raise ValueError("invalid or oversized policy stream")
    return {
        "bz2_sha256": hashlib.sha256(compressed).hexdigest(),
        "bz2_size": len(compressed),
        "pp_sha256": hashlib.sha256(policy).hexdigest(),
        "pp_size": len(policy),
    }


@dataclass(frozen=True)
class RpmIdentity:
    name: str
    nevra: str


@dataclass(frozen=True)
class PayloadEntry:
    path: str
    kind: str
    mode: int
    user: str
    group: str
    content: bytes = b""
    target: str = ""


class RpmBackend(Protocol):
    def authenticate(self, key: bytes, rpms: Sequence[bytes]) -> list[RpmIdentity]: ...

    def payload(self, rpm: bytes) -> list[PayloadEntry]: ...


Runner = Callable[..., tuple[int, bytes]]


def run_bounded(
    argv: Sequence[str],
    *,
    limit: int,
    work: Path,
    merge_stderr: bool = False,
) -> tuple[int, bytes]:
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": str(work), "TMPDIR": str(work)}
    process = subprocess.Popen(
        list(argv),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT if merge_stderr else subprocess.DEVNULL,
        env=env,
        cwd=work,
    )
    assert process.stdout is not None
    timer = threading.Timer(TOOL_TIMEOUT, process.kill)
    timer.start()
    try:
        output = process.stdout.read(limit + 1)
        if len(output) > limit:
            process.kill()
            process.wait()
            raise ProducerError("tool output exceeds limit")
        return process.wait(), output
    except BaseException:
        process.kill()
        process.wait()
        raise
    finally:
        timer.cancel()
        process.stdout.close()


@contextlib.contextmanager
def _private_directory() -> Iterator[Path]:
    path = Path(tempfile.mkdtemp(prefix="snapd-producer."))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def _align(value: int) -> int:
    return (value + 3) & ~3


def parse_cpio(data: bytes, *, max_file: int = image.MAX_FILE_SIZE,
               max_total: int = MAX_PAYLOAD) -> dict[str, bytes]:
    offset = 0
    names: set[str] = set()
    regular: dict[str, tuple[int, bytes]] = {}
    groups: dict[tuple[int, int, int], list[str]] = {}
    total = 0
    while True:
        header = data[offset:offset + 110]
        if (
            len(header) != 110
            or header[:6] != b"070701"
            or not _HEX_FIELDS.fullmatch(header[6:])
        ):
            raise ProducerError("invalid cpio header")
        values = [int(header[6 + 8 * index:14 + 8 * index], 16) for index in range(13)]
        inode, mode, _uid, _gid, links, _mtime, size, major, minor = values[:9]
        name_size = values[11]
        if not 1 <= name_size <= 4097:
            raise ProducerError("invalid cpio name size")
        name_end = offset + 110 + name_size
        raw_name = data[offset + 110:name_end]
        if len(raw_name) != name_size or raw_name[-1:] != b"\0":
            raise ProducerError("invalid cpio name")
        offset = _align(name_end)
        if raw_name[:-1] == b"TRAILER!!!":
            if size or any(data[offset:]):
                raise ProducerError("invalid cpio trailer")
            break
        if size > max_file:
            raise ProducerError("cpio member too large")
        total += size
        content = data[offset:offset + size]
        if len(content) != size or total > max_total:
            raise ProducerError("invalid cpio payload")
        offset = _align(offset + size)
        try:
            name = raw_name[:-1].decode("ascii")
        except UnicodeDecodeError:
            raise ProducerError("invalid cpio name") from None
        if not name.startswith("./") or name in names:
            raise ProducerError("invalid or duplicate cpio name")
        names.add(name)
        if stat.S_ISREG(mode):
            path = name[1:]
            regular[path] = (size, content)
            if links > 1:
                groups.setdefault((major, minor, inode), []).append(path)
    for members in groups.values():
        holders = [path for path in members if regular[path][0]]
        if len(holders) > 1:
            raise ProducerError("ambiguous hard link payload")
        content = regular[holders[0]][1] if holders else b""
        for path in members:
            regular[path] = (len(content), content)
    return {path: content for path, (_size, content) in regular.items()}


@dataclass(frozen=True)
class FileRecord:
    path: str
    mode: int
    user: str
    group: str
    flags: int
    target: str
    size: int
    digest: str


def parse_file_listing(text: str) -> list[FileRecord]:
    if text and not text.endswith("\n"):
        raise ProducerError("truncated RPM file listing")
    records = []
    for line in text.splitlines():
        fields = line.split("\t")
        if len(fields) != 8:
            raise ProducerError("invalid RPM file listing")
        path, mode, user, group, flags, target, size, digest = fields
        try:
            records.append(
                FileRecord(path, int(mode, 10), user, group, int(flags, 10),
                           target, int(size, 10), digest)
            )
        except ValueError:
            raise ProducerError("invalid RPM file listing number") from None
        if records[-1].mode < 0 or records[-1].size < 0 or records[-1].flags < 0:
            raise ProducerError("invalid RPM file listing number")
    return records


def build_payload(records: Sequence[FileRecord], contents: Mapping[str, bytes]) -> list[PayloadEntry]:
    entries: list[PayloadEntry] = []
    expected: set[str] = set()
    seen: set[str] = set()
    for record in records:
        if record.path in seen:
            raise ProducerError("duplicate RPM path")
        seen.add(record.path)
        if record.flags & RPMFILE_GHOST:
            continue
        if stat.S_ISDIR(record.mode):
            kind, content, target = "directory", b"", ""
        elif stat.S_ISLNK(record.mode):
            kind, content, target = "symlink", b"", record.target
            if not target:
                raise ProducerError("empty symlink target")
        elif stat.S_ISREG(record.mode):
            kind, target = "file", ""
            if record.path not in contents:
                raise ProducerError("missing payload file")
            content = contents[record.path]
            expected.add(record.path)
            digest = hashlib.sha256(content).hexdigest()
            if len(content) != record.size or (
                record.digest != digest and not (record.size == 0 and not record.digest)
            ):
                raise ProducerError("payload differs from RPM header")
        else:
            raise ProducerError("unsupported RPM file type")
        entries.append(
            PayloadEntry(record.path, kind, record.mode, record.user, record.group,
                         content, target)
        )
    if set(contents) != expected:
        raise ProducerError("payload has files not in the RPM header")
    return entries


class SystemRpmBackend:
    def __init__(self, run: Runner = run_bounded) -> None:
        self.run = run

    @staticmethod
    def _arguments(work: Path) -> list[str]:
        (work / "rpmdb").mkdir(mode=0o700)
        (work / "locks").mkdir(mode=0o700)
        return [
            "--noplugins", "--dbpath", str(work / "rpmdb"),
            "--define", "_keyring rpmdb",
            "--define", f"_rpmlock_path {work}/locks/rpm.lock",
            "--define", f"_keyring_lockpath {work}/locks/keyring.lock",
        ]

    @staticmethod
    def _write(path: Path, data: bytes) -> None:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "wb") as target:
            target.write(data)

    def _checked(self, argv: Sequence[str], work: Path, limit: int, *,
                 merge_stderr: bool = False) -> bytes:
        status, output = self.run(argv, limit=limit, work=work, merge_stderr=merge_stderr)
        if status != 0:
            raise ProducerError(f"{Path(argv[0]).name} failed")
        return output

    def authenticate(self, key: bytes, rpms: Sequence[bytes]) -> list[RpmIdentity]:
        with _private_directory() as work:
            arguments = self._arguments(work)
            key_path = work / "fedora.asc"
            self._write(key_path, key)
            paths = []
            for index, blob in enumerate(rpms):
                paths.append(work / f"{index}.rpm")
                self._write(paths[-1], blob)
            self._checked([RPM, *arguments, "--import", str(key_path)], work, MAX_SMALL_INPUT)
            evidence = self._checked(
                [RPMKEYS, *arguments, "--checksig", "--verbose", *map(str, paths)],
                work, MAX_SMALL_INPUT, merge_stderr=True,
            )
            required = "".join(
                f"{path}:\n"
                f"    Header OpenPGP V4 RSA/SHA256 signature, key fingerprint: "
                f"{FEDORA_FINGERPRINT}: OK\n"
                "    Header SHA256 digest: OK\n"
                "    Payload SHA256 digest: OK\n"
                for path in paths
            )
            if evidence != required.encode("ascii"):
                raise ProducerError("RPM authentication failed")
            identities = []
            for path in paths:
                output = self._checked(
                    [RPM, *arguments, "-qp", "--qf",
                     "%{NAME} %{EPOCHNUM} %{VERSION} %{RELEASE} %{ARCH}\n", str(path)],
                    work, 4096,
                )
                fields = output.decode("ascii", "replace").split()
                if len(fields) != 5 or not output.endswith(b"\n") or output.count(b"\n") != 1:
                    raise ProducerError("invalid RPM identity")
                name, epoch, version, rel, arch = fields
                identities.append(RpmIdentity(name, f"{name}-{epoch}:{version}-{rel}.{arch}"))
            return identities

    def payload(self, rpm: bytes) -> list[PayloadEntry]:
        with _private_directory() as work:
            arguments = self._arguments(work)
            path = work / "payload.rpm"
            self._write(path, rpm)
            listing = self._checked(
                [RPM, *arguments, "-qp", "--qf", FILE_QUERY, str(path)],
                work, MAX_PAYLOAD,
            )
            try:
                records = parse_file_listing(listing.decode("utf-8"))
            except UnicodeDecodeError:
                raise ProducerError("invalid RPM file listing encoding") from None
            if records:
                algorithm = self._checked(
                    [RPM, *arguments, "-qp", "--qf", "%{FILEDIGESTALGO}\n", str(path)],
                    work, 64,
                )
                if algorithm != f"{RPM_DIGEST_SHA256}\n".encode("ascii"):
                    raise ProducerError("unsupported RPM file digest algorithm")
            cpio = self._checked([RPM2CPIO, str(path)], work, MAX_PAYLOAD + (1 << 20))
            return build_payload(records, parse_cpio(cpio))


def read_regular(path: str | Path, limit: int, *, follow: bool = False) -> bytes:
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | (0 if follow else os.O_NOFOLLOW)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ProducerError(f"invalid input file: {path}")
        data = source.read(limit + 1)
        if len(data) != info.st_size or len(data) > limit:
            raise ProducerError(f"input file changed: {path}")
        return data


def _write_exclusive(path: Path, data: bytes) -> None:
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


@dataclass(frozen=True)
class Authenticated:
    identities: Mapping[str, RpmIdentity]
    blobs: Mapping[str, bytes]

    def hashes(self) -> dict[str, str]:
        return {name: hashlib.sha256(self.blobs[name]).hexdigest() for name in self.blobs}


def authenticate(backend: RpmBackend, key: bytes, blobs: Sequence[bytes],
                 names: Sequence[str]) -> Authenticated:
    if len(blobs) != len(names) or len(set(blobs)) != len(blobs):
        raise ProducerError("unexpected RPM input set")
    identities = backend.authenticate(key, blobs)
    if len(identities) != len(blobs):
        raise ProducerError("unexpected RPM identity count")
    by_name = {identity.name: (identity, blob) for identity, blob in zip(identities, blobs, strict=True)}
    if set(by_name) != set(names) or len(by_name) != len(blobs):
        raise ProducerError("unexpected RPM set")
    for name, (identity, _blob) in by_name.items():
        if identity.nevra != RPM_NEVRAS[name]:
            raise ProducerError(f"unexpected NEVRA for {name}")
    return Authenticated(
        {name: pair[0] for name, pair in by_name.items()},
        {name: pair[1] for name, pair in by_name.items()},
    )


def _relative(path: str) -> str:
    if type(path) is not str or not path.startswith("/"):
        raise ProducerError("invalid RPM path")
    parts = path[1:].split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ProducerError("non-canonical RPM path")
    return path[1:]


def _entry(relative: str, item: PayloadEntry):
    if item.user != "root" or item.group != "root":
        raise ProducerError(f"unsupported owner: {relative}")
    mode = item.mode & 0o7777
    capabilities = None
    if relative in (DAEMON, CONFINE):
        if item.kind != "file":
            raise ProducerError(f"executable is not a regular file: {relative}")
        mode = 0o755
        capabilities = FILECAPS if relative == CONFINE else None
    elif item.kind == "symlink":
        mode = 0o777
    elif mode & 0o7000:
        raise ProducerError(f"special mode bits: {relative}")
    return image.Entry(
        relative, item.kind, mode, 0, 0,
        content=item.content, target=item.target, filecaps=capabilities,
    )


@dataclass(frozen=True)
class Assembly:
    entries: tuple
    policy: bytes
    release: str


def assemble(payloads: Mapping[str, Sequence[PayloadEntry]], os_release: bytes) -> Assembly:
    owned: dict[str, Any] = {}
    policies: list[tuple[str, str, PayloadEntry]] = []
    for name in RPM_NAMES:
        for item in payloads[name]:
            relative = _relative(item.path)
            if relative.split("/", 1)[0] != "usr":
                continue
            if any(not PATH_PART.fullmatch(part) for part in relative.split("/")):
                raise ProducerError("unsupported path component")
            if relative.rsplit("/", 1)[-1] == POLICY_NAME:
                policies.append((name, relative, item))
                continue
            if masked_path(relative):
                continue
            if relative == RELEASE_PARENT or relative.startswith(RELEASE_PARENT + "/"):
                raise ProducerError("RPM owns the generated extension-release path")
            entry = _entry(relative, item)
            previous = owned.get(relative)
            if previous is not None and (previous.kind != "directory" or previous != entry):
                raise ProducerError(f"conflicting RPM path: {relative}")
            owned[relative] = entry
    if len(policies) != 1:
        raise ProducerError("expected exactly one SELinux policy module")
    policy_rpm, policy_path, policy_item = policies[0]
    if (
        policy_rpm != "snapd-selinux"
        or policy_item.kind != "file"
        or not policy_path.startswith(POLICY_DIRECTORY)
    ):
        raise ProducerError("unexpected SELinux policy module location")
    for required in (DAEMON, CONFINE):
        entry = owned.get(required)
        if entry is None or entry.kind != "file":
            raise ProducerError(f"missing executable: {required}")
    tree = dict(owned)
    tree[RELEASE_PARENT] = image.Entry(RELEASE_PARENT, "directory", 0o755, 0, 0)
    for path in list(tree):
        parts = path.split("/")
        for count in range(1, len(parts)):
            ancestor = "/".join(parts[:count])
            existing = tree.get(ancestor)
            if existing is None:
                tree[ancestor] = image.Entry(ancestor, "directory", 0o755, 0, 0)
            elif existing.kind != "directory":
                raise ProducerError(f"parent is not a directory: {ancestor}")
    with _private_directory() as work:
        source = work / "os-release"
        _write_exclusive(source, os_release)
        text = release.extension_release(source)
    tree[RELEASE_PATH] = image.Entry(
        RELEASE_PATH, "file", 0o644, 0, 0, content=text.encode("ascii")
    )
    entries = tuple(tree[path] for path in sorted(tree))
    image.validate_entries(entries)
    policy = policy_item.content
    policy_metadata(policy)
    return Assembly(entries, policy, text)


def request_document(assembly: Assembly, hashes: Mapping[str, str],
                     os_release: bytes) -> dict[str, object]:
    paths: list[dict[str, object]] = []
    for entry in assembly.entries:
        if entry.path == RELEASE_PATH:
            continue
        if entry.path == RELEASE_PARENT:
            paths.append({"path": entry.path, "type": "absent", "mode": None,
                          "uid": None, "gid": None, "filecaps": None})
            continue
        paths.append({
            "path": entry.path, "type": entry.kind, "mode": entry.mode,
            "uid": entry.uid, "gid": entry.gid, "filecaps": entry.filecaps,
        })
    document = {
        "version": 1,
        "os_release_sha256": hashlib.sha256(os_release).hexdigest(),
        "rpms": dict(sorted(hashes.items())),
        "policy_sha256": hashlib.sha256(assembly.policy).hexdigest(),
        "paths": paths,
        "generated": [RELEASE_PATH],
    }
    validate_request_schema(document)
    return document


@dataclass
class Services:
    rpm: RpmBackend = field(default_factory=SystemRpmBackend)
    squash: Any = None
    os_release: Path = Path("/etc/os-release")


def _load_trio(services: Services, key: bytes, rpm_paths: Sequence[str]) -> Authenticated:
    blobs = [read_regular(path, MAX_RPM) for path in rpm_paths]
    return authenticate(services.rpm, key, blobs, RPM_NAMES)


def _assemble_trio(services: Services, trusted: Authenticated, os_release: bytes) -> Assembly:
    payloads = {name: services.rpm.payload(trusted.blobs[name]) for name in RPM_NAMES}
    return assemble(payloads, os_release)


def measurement_request(services: Services, *, base: str, key_path: str,
                        rpm_paths: Sequence[str]) -> bytes:
    if base != "/":
        raise ProducerError("measurement-request requires --base /")
    key = read_regular(key_path, MAX_SMALL_INPUT)
    trusted = _load_trio(services, key, rpm_paths)
    os_release = read_regular(services.os_release, 65536, follow=True)
    assembly = _assemble_trio(services, trusted, os_release)
    document = request_document(assembly, trusted.hashes(), os_release)
    return canonical_json(document)


def export_policy(services: Services, *, key_path: str, rpm_path: str,
                  output: Path) -> bytes:
    key = read_regular(key_path, MAX_SMALL_INPUT)
    blob = read_regular(rpm_path, MAX_RPM)
    trusted = authenticate(services.rpm, key, [blob], ("snapd-selinux",))
    candidates = [
        item for item in services.rpm.payload(blob)
        if item.path.rsplit("/", 1)[-1] == POLICY_NAME
    ]
    if len(candidates) != 1:
        raise ProducerError("expected exactly one SELinux policy module")
    item = candidates[0]
    if item.kind != "file" or not _relative(item.path).startswith(POLICY_DIRECTORY):
        raise ProducerError("unexpected SELinux policy module location")
    metadata = policy_metadata(item.content)
    _write_exclusive(Path(output), item.content)
    return canonical_json({
        "version": 1,
        "package": {
            "name": "snapd-selinux",
            "nevra": trusted.identities["snapd-selinux"].nevra,
            "sha256": trusted.hashes()["snapd-selinux"],
        },
        "policy": metadata,
        "fedora_key_sha256": hashlib.sha256(key).hexdigest(),
    })


def load_labels(path: str, entries: Sequence) -> dict[str, str]:
    document = parse_json(read_regular(path, MAX_SMALL_INPUT))
    if type(document) is not dict:
        raise ProducerError("invalid SELinux label map")
    known = {entry.path for entry in entries} - {RELEASE_PARENT, RELEASE_PATH}
    for key, value in document.items():
        if key not in known:
            raise ProducerError(f"label for unknown path: {key}")
        image.validate_selinux_context(value)
    return document


def build(services: Services, *, key_path: str, rpm_paths: Sequence[str],
          os_release_path: str, output_dir: Path, expect_request: str | None = None,
          labels_path: str | None = None) -> dict[str, object]:
    key = read_regular(key_path, MAX_SMALL_INPUT)
    trusted = _load_trio(services, key, rpm_paths)
    os_release = read_regular(os_release_path, 65536, follow=True)
    assembly = _assemble_trio(services, trusted, os_release)
    request = canonical_json(request_document(assembly, trusted.hashes(), os_release))
    if expect_request is not None and read_regular(expect_request, MAX_PAYLOAD) != request:
        raise ProducerError("build does not match the expected measurement request")
    labels = load_labels(labels_path, assembly.entries) if labels_path else {}
    entries = [
        dataclasses.replace(entry, selinux=labels[entry.path])
        if entry.path in labels else entry
        for entry in assembly.entries
    ]
    policy = policy_metadata(assembly.policy)
    inventory = {
        "version": 1,
        "rpms": {
            name: {"nevra": trusted.identities[name].nevra, "sha256": digest}
            for name, digest in sorted(trusted.hashes().items())
        },
        "policy": policy,
    }
    output_dir = Path(output_dir)
    output_dir.mkdir(mode=0o700)
    try:
        result = image.build_image(
            entries, output_dir / IMAGE_NAME, backend=services.squash
        )
        _write_exclusive(output_dir / INVENTORY_NAME, canonical_json(inventory))
    except BaseException:
        shutil.rmtree(output_dir, ignore_errors=True)
        raise
    return {"image": result, "inventory": inventory}


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise UsageError(message)


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="producer.py", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True, parser_class=_Parser)
    request = commands.add_parser("measurement-request", allow_abbrev=False)
    request.add_argument("--base", required=True)
    request.add_argument("--root", help=argparse.SUPPRESS)
    request.add_argument("--fedora-key", required=True)
    request.add_argument("--rpm", action="append", required=True)
    policy = commands.add_parser("export-policy", allow_abbrev=False)
    policy.add_argument("--fedora-key", required=True)
    policy.add_argument("--rpm", required=True)
    policy.add_argument("--output", required=True)
    builder = commands.add_parser("build", allow_abbrev=False)
    builder.add_argument("--fedora-key", required=True)
    builder.add_argument("--rpm", action="append", required=True)
    builder.add_argument("--os-release", required=True)
    builder.add_argument("--output-dir", required=True)
    builder.add_argument("--expect-request")
    builder.add_argument("--selinux-labels")
    return parser


def main(argv: Sequence[str] | None = None, *, services: Services | None = None,
         stdout: BinaryIO | None = None, stderr: BinaryIO | None = None) -> int:
    out = stdout if stdout is not None else sys.stdout.buffer
    err = stderr if stderr is not None else sys.stderr.buffer
    try:
        args = _parser().parse_args(list(sys.argv[1:] if argv is None else argv))
        if args.command == "measurement-request" and args.root is not None:
            raise UsageError("--root is refused; run with --base / inside the guest")
        if args.command in ("measurement-request", "build") and len(args.rpm) != 3:
            raise UsageError("exactly three --rpm arguments are required")
    except UsageError as exc:
        err.write(f"producer.py: error: {exc}\n".encode())
        return 2
    services = services if services is not None else Services()
    try:
        if args.command == "measurement-request":
            result = measurement_request(
                services, base=args.base, key_path=args.fedora_key, rpm_paths=args.rpm
            )
        elif args.command == "export-policy":
            result = export_policy(
                services, key_path=args.fedora_key, rpm_path=args.rpm,
                output=Path(args.output),
            )
        else:
            report = build(
                services, key_path=args.fedora_key, rpm_paths=args.rpm,
                os_release_path=args.os_release, output_dir=Path(args.output_dir),
                expect_request=args.expect_request, labels_path=args.selinux_labels,
            )
            result = canonical_json(report)
    except (ValueError, OSError) as exc:
        err.write(f"producer.py: error: {exc}\n".encode())
        return 1
    out.write(result)
    out.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
