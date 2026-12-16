"""Offline snapd measurement collector: request contract (JSON v1) and SELinux labels.

This file is self-contained on purpose: the collector medium carries only
``cli.py`` and ``measure.py``. The request contract below is a verbatim port of
``validate_request_schema`` and ``parse_request`` from the producer, and the
tests pin both to ``producer.py``.
"""

import ctypes
import errno
import json
import os
import re
import selectors
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import PurePosixPath
from typing import NoReturn, Protocol

RPM_NAMES = ("snap-confine", "snapd", "snapd-selinux")
RELEASE_PARENT = "usr/lib/extension-release.d"
RELEASE_PATH = "usr/lib/extension-release.d/extension-release.luminusos-snapd"
DAEMON = "usr/libexec/snapd/snapd"
CONFINE = "usr/libexec/snapd/snap-confine"
FILECAPS = "0x012c000f"
POLICY_NAME = "snappy.pp.bz2"
MAX_PATHS = 100_000
MAX_LABELS = 1024 * 1024

HASH = re.compile(r"[0-9a-f]{64}\Z")
PATH_PART = re.compile(r"[A-Za-z0-9_+.,@:=~-]+\Z")
SELINUX_CONTEXT = re.compile(
    r"[a-z_][a-z0-9_]*:[a-z_][a-z0-9_]*:[a-z_][a-z0-9_]*:(?P<level>[^:].*)\Z"
)
_SENSITIVITY = re.compile(r"s(0|[1-9][0-9]?)\Z")
_CATEGORY = re.compile(r"c(0|[1-9][0-9]{0,3})(?:\.c(0|[1-9][0-9]{0,3}))?\Z")
REQUEST_FIELDS = frozenset(
    {"version", "os_release_sha256", "rpms", "policy_sha256", "paths", "generated"}
)
RECORD_FIELDS = frozenset({"path", "type", "mode", "uid", "gid", "filecaps"})

MATCHPATHCON = "/usr/sbin/matchpathcon"
LIBSELINUX = "libselinux.so.1"
TOOL_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
TOOL_TIMEOUT = 120.0
TOOL_OUTPUT_LIMIT = 1024 * 1024
MATCH_CHUNK = 128
KIND_MODE = {"directory": "d", "file": "f", "symlink": "l"}


class MeasureError(ValueError):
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
            raise MeasureError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(name: str) -> NoReturn:
    raise MeasureError(f"invalid JSON constant: {name}")


def parse_json(data: bytes | str) -> object:
    if type(data) is str:
        try:
            raw = data.encode("utf-8")
        except UnicodeEncodeError:
            raise MeasureError("invalid JSON") from None
    elif type(data) is bytes:
        raw = data
    else:
        raise MeasureError("invalid JSON input type")
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_constant=_reject_constant,
        )
    except MeasureError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise MeasureError("invalid JSON") from exc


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


def parse(data: bytes | str) -> dict[str, object]:
    document = parse_json(data)
    validate_request_schema(document)
    raw = data.encode("utf-8") if type(data) is str else data
    if canonical_json(document) != raw:
        raise MeasureError("request is not canonical")
    assert isinstance(document, dict)
    return document


def validate(document: object) -> None:
    validate_request_schema(document)


parse_request = parse


def _parse_level(text: str) -> tuple[int, frozenset[int]]:
    sensitivity, separator, categories = text.partition(":")
    match = _SENSITIVITY.fullmatch(sensitivity)
    if match is None:
        raise MeasureError("invalid SELinux sensitivity")
    members: set[int] = set()
    if separator:
        previous_end = -1
        for item in categories.split(","):
            category = _CATEGORY.fullmatch(item)
            if category is None:
                raise MeasureError("invalid SELinux category")
            start = int(category.group(1))
            end = int(category.group(2)) if category.group(2) is not None else start
            if end < start or start <= previous_end:
                raise MeasureError("unordered or overlapping SELinux categories")
            members.update(range(start, end + 1))
            previous_end = end
    return int(match.group(1)), frozenset(members)


def validate_selinux_context(context: str) -> str:
    if (
        type(context) is not str
        or len(context) > 255
        or not context.isascii()
        or (match := SELINUX_CONTEXT.fullmatch(context)) is None
    ):
        raise MeasureError("invalid SELinux context")
    bounds = match.group("level").split("-")
    if len(bounds) > 2:
        raise MeasureError("invalid SELinux level")
    low_sensitivity, low_categories = _parse_level(bounds[0])
    if len(bounds) == 2:
        high_sensitivity, high_categories = _parse_level(bounds[1])
        if low_sensitivity > high_sensitivity or not low_categories <= high_categories:
            raise MeasureError("SELinux high level does not dominate the low level")
    return context


def labelled_paths(document: Mapping[str, object]) -> list[str]:
    validate_request_schema(document)
    records = document["paths"]
    assert isinstance(records, list)
    return [item["path"] for item in records if item["type"] != "absent"]


def labels_document(labels: Mapping[str, str]) -> bytes:
    return canonical_json(dict(labels))


def validate_labels(document: Mapping[str, object], labels: object) -> None:
    expected = labelled_paths(document)
    if type(labels) is not dict:
        raise MeasureError("invalid SELinux label map")
    if any(type(key) is not str for key in labels):
        raise MeasureError("invalid SELinux label map")
    known = set(expected)
    for key in labels:
        if key not in known:
            raise MeasureError(f"label for unknown path: {key}")
    for key in expected:
        if key not in labels:
            raise MeasureError(f"missing label for path: {key}")
    for value in labels.values():
        validate_selinux_context(value)
    if len(labels_document(labels)) > MAX_LABELS:
        raise MeasureError("SELinux label map is too large")


def parse_labels(data: bytes | str, document: Mapping[str, object] | None = None) -> dict[str, str]:
    labels = parse_json(data)
    if type(labels) is not dict:
        raise MeasureError("invalid SELinux label map")
    raw = data.encode("utf-8") if type(data) is str else data
    if any(type(key) is not str for key in labels):
        raise MeasureError("invalid SELinux label map")
    for value in labels.values():
        validate_selinux_context(value)
    if canonical_json(labels) != raw:
        raise MeasureError("SELinux label map is not canonical")
    if len(raw) > MAX_LABELS:
        raise MeasureError("SELinux label map is too large")
    if document is not None:
        validate_labels(document, labels)
    return labels


Runner = Callable[..., tuple[int, bytes, bytes]]


def run_bounded(
    argv: Sequence[str],
    *,
    limit: int = TOOL_OUTPUT_LIMIT,
    timeout: float = TOOL_TIMEOUT,
) -> tuple[int, bytes, bytes]:
    process = subprocess.Popen(
        list(argv),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=dict(TOOL_ENV),
        cwd="/",
    )
    assert process.stdout is not None and process.stderr is not None
    streams = (process.stdout, process.stderr)
    buffers: dict[int, bytearray] = {stream.fileno(): bytearray() for stream in streams}
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            for stream in streams:
                selector.register(stream, selectors.EVENT_READ)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise MeasureError("tool timeout")
                for key, _ in selector.select(remaining):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    buffer = buffers[key.fd]
                    buffer += chunk
                    if len(buffer) > limit:
                        raise MeasureError("tool output exceeds limit")
        try:
            status = process.wait(timeout=max(deadline - time.monotonic(), 0.001))
        except subprocess.TimeoutExpired:
            raise MeasureError("tool timeout") from None
        return status, bytes(buffers[streams[0].fileno()]), bytes(buffers[streams[1].fileno()])
    except BaseException:
        process.kill()
        process.wait()
        raise
    finally:
        for stream in streams:
            stream.close()


class LabBackend(Protocol):
    def predict(self, kind: str, paths: Sequence[str]) -> list[str]: ...

    def is_valid(self, context: str) -> bool: ...

    def exists(self, root: str, path: str) -> bool: ...


class SystemBackend:
    """Reads the running system only: matchpathcon, libselinux and lstat."""

    def __init__(
        self,
        *,
        run: Runner = run_bounded,
        matchpathcon: str = MATCHPATHCON,
        library: object | None = None,
    ) -> None:
        self.run = run
        self.matchpathcon = matchpathcon
        self._library = library

    def _libselinux(self) -> object:
        if self._library is None:
            try:
                library = ctypes.CDLL(LIBSELINUX, use_errno=True)
                library.is_selinux_enabled.argtypes = []
                library.is_selinux_enabled.restype = ctypes.c_int
                library.security_check_context_raw.argtypes = [ctypes.c_char_p]
                library.security_check_context_raw.restype = ctypes.c_int
            except (OSError, AttributeError):
                raise MeasureError("libselinux is unavailable") from None
            if library.is_selinux_enabled() != 1:
                raise MeasureError("SELinux is not enabled")
            self._library = library
        return self._library

    def predict(self, kind: str, paths: Sequence[str]) -> list[str]:
        mode = KIND_MODE.get(kind)
        if mode is None or not paths:
            raise MeasureError("invalid matchpathcon query")
        contexts: list[str] = []
        for start in range(0, len(paths), MATCH_CHUNK):
            chunk = list(paths[start:start + MATCH_CHUNK])
            if any(type(path) is not str or not path.startswith("/") for path in chunk):
                raise MeasureError("invalid matchpathcon query")
            argv = [self.matchpathcon, "-N", "-n", "-m", mode, *chunk]
            try:
                status, output, diagnostics = self.run(argv)
            except OSError:
                raise MeasureError("matchpathcon cannot run") from None
            if status != 0 or diagnostics:
                raise MeasureError("matchpathcon failed")
            if not output.endswith(b"\n"):
                raise MeasureError("truncated matchpathcon output")
            try:
                lines = output[:-1].decode("ascii").split("\n")
            except UnicodeDecodeError:
                raise MeasureError("invalid matchpathcon output") from None
            if len(lines) != len(chunk):
                raise MeasureError("unexpected matchpathcon output")
            contexts.extend(validate_selinux_context(line) for line in lines)
        return contexts

    def is_valid(self, context: str) -> bool:
        validate_selinux_context(context)
        library = self._libselinux()
        ctypes.set_errno(0)
        result = library.security_check_context_raw(context.encode("ascii"))
        if result == 0:
            return True
        if result == -1 and ctypes.get_errno() == errno.EINVAL:
            return False
        raise MeasureError("cannot verify SELinux context")

    def exists(self, root: str, path: str) -> bool:
        target = f"/{path}" if root == "/" else f"{root}/{path}"
        try:
            os.lstat(target)
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError:
            raise MeasureError(f"cannot inspect path: {path}") from None
        return True


class RealLab:
    """Measures SELinux contexts for a request without changing the host."""

    def __init__(self, backend: LabBackend | None = None, *, root: str = "/") -> None:
        if type(root) is not str or not root.startswith("/") or "\0" in root or (
            root != "/" and any(part in {"", ".", ".."} for part in root[1:].split("/"))
        ):
            raise MeasureError("invalid laboratory root")
        self.backend: LabBackend = backend if backend is not None else SystemBackend()
        self.root = root

    def _check_absent(self, document: Mapping[str, object]) -> None:
        records = document["paths"]
        generated = document["generated"]
        assert isinstance(records, list) and isinstance(generated, list)
        for path in [item["path"] for item in records if item["type"] == "absent"] + generated:
            if self.backend.exists(self.root, path):
                raise MeasureError(f"path that must be absent exists: {path}")

    def _predict(self, document: Mapping[str, object]) -> dict[str, str]:
        records = document["paths"]
        assert isinstance(records, list)
        measured: dict[str, str] = {}
        for kind in KIND_MODE:
            paths = [item["path"] for item in records if item["type"] == kind]
            if not paths:
                continue
            contexts = self.backend.predict(kind, ["/" + path for path in paths])
            if type(contexts) is not list or len(contexts) != len(paths):
                raise MeasureError("unexpected prediction count")
            for path, context in zip(paths, contexts, strict=True):
                measured[path] = validate_selinux_context(context)
        return {path: measured[path] for path in labelled_paths(document)}

    def _verify(self, labels: Mapping[str, str]) -> None:
        verdicts: dict[str, bool] = {}
        for path, context in labels.items():
            if context not in verdicts:
                verdicts[context] = self.backend.is_valid(context) is True
            if not verdicts[context]:
                raise MeasureError(f"context is not valid in the loaded policy: {path}")

    def measure(self, document: Mapping[str, object]) -> dict[str, str]:
        validate_request_schema(document)
        self._check_absent(document)
        labels = self._predict(document)
        self._verify(labels)
        validate_labels(document, labels)
        return labels

    def measure_request(self, data: bytes | str) -> bytes:
        return labels_document(self.measure(parse(data)))
