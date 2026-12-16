"""Pins and helpers shared by the offline guest and the trusted host receiver.

The host executes this module from source, so it must not rely on ``__file__``.
"""

import hashlib
import hmac
import importlib
import importlib.abc
import importlib.util
import os
import re
import stat
import sys
from collections.abc import Callable, Mapping
from pathlib import Path

MEDIA = Path("/mnt/snapd_lab")
CHANNEL_NAME = "org.luminusos.snapd.request"
MAX_REQUEST = 16 * 1024 * 1024
MAX_MODULE = 4 * 1024 * 1024
STAGE_PREFIX = "LUMINUS_LAB_STAGE "
FAIL_PREFIX = "LUMINUS_LAB_FAIL "
STAGES = ("guard", "prepare", "produce", "validate", "transfer", "complete")
FAIL_REASONS = (
    "environment", "inventory", "module", "providers", "selection",
    "guard_destination", "guard_wal", "guard_journal",
    "child_launch", "child_destination", "child_exists", "child_wal", "child_journal",
    "env_identity", "env_virt", "env_release", "env_mounts", "env_enforcing",
    "env_network",
)

RPM_NAMES = ("snap-confine", "snapd", "snapd-selinux")
RPM_FILES = {
    "snap-confine": "snap-confine-2.77.1-0.fc45.x86_64.rpm",
    "snapd": "snapd-2.77.1-0.fc45.x86_64.rpm",
    "snapd-selinux": "snapd-selinux-2.77.1-0.fc45.noarch.rpm",
}
RPMS = tuple(MEDIA / "rpms" / RPM_FILES[name] for name in RPM_NAMES)

RPM_HASHES = {
    "snap-confine": "38f76cc199bc99808be959086d2fd90b6feefb0e8a33a78b679b11fe6912a6d3",
    "snapd": "df49e9d73f2cd36274298855dcdd1cec08a1704ff98d3a931ad1f33ac693f19c",
    "snapd-selinux": "ab4e9fa22dbb72f73fcd8afd683518924ae908f8019307b4eb85fb5365fa8c73",
}
POLICY_HASH = "f4da1b0a658244652cefade46225f6069b6bb0a06b738e48ed98ff5a7b989336"

HELPER_HASHES = {
    "image.py": "1fd8fc4ec9d9534041930656948ba401701d2146187a02d2ea975ff1c1d0db95",
    "release.py": "d0310fdddc16cdcbb72e3661be95df585721a2044f69a98fec2e0356c45c54f7",
}
COLLECTOR_HASHES = {
    "cli.py": "1db5c25a23c1030a5d8320af58acd229b723b6f1e0d7c9a948ac9b6257d3b5f1",
    "measure.py": "8d41758a1cc4454d45235ab3fc4a224e93d2946117757bf911447bc3ee30496b",
}
COLLECTOR_ENTRY_POINTS = ("measure.py", "cli.py")
COLLECTOR_API = ("parse", "validate", "validate_request_schema")

_HASH = re.compile(r"[0-9a-f]{64}\Z")


class LabFailure(Exception):
    """A guest failure that may carry one whitelisted serial diagnostic reason."""

    def __init__(self, message: str, *, reason: str | None = None) -> None:
        super().__init__(message)
        if reason is not None and reason not in FAIL_REASONS:
            raise ValueError("unknown failure reason")
        self.reason = reason


def is_hash(value: object) -> bool:
    return isinstance(value, str) and _HASH.match(value) is not None


def pins_complete() -> bool:
    return is_hash(POLICY_HASH) and all(is_hash(value) for value in RPM_HASHES.values())


def _open_regular(path: str | Path) -> int:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd


def digest(path: str | Path) -> str:
    hasher = hashlib.sha256()
    with os.fdopen(_open_regular(path), "rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            hasher.update(block)
    return hasher.hexdigest()


def _read_pinned(path: Path, expected: str) -> bytes:
    if not is_hash(expected):
        raise ValueError("invalid collector pin")
    with os.fdopen(_open_regular(path), "rb") as source:
        data = source.read(MAX_MODULE + 1)
    if len(data) > MAX_MODULE or not hmac.compare_digest(
        hashlib.sha256(data).hexdigest(), expected
    ):
        raise ValueError("collector hash mismatch")
    return data


class _PinnedFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Serves only verified, already-read collector sources; nothing else is importable."""

    def __init__(self, directory: Path, sources: Mapping[str, bytes]) -> None:
        self.directory = directory
        self.sources = {name.removesuffix(".py"): data for name, data in sources.items()}

    def find_spec(self, fullname, path=None, target=None):
        if fullname not in self.sources:
            return None
        origin = str(self.directory / f"{fullname}.py")
        return importlib.util.spec_from_loader(fullname, self, origin=origin)

    def create_module(self, spec):
        return None

    def exec_module(self, module) -> None:
        origin = module.__spec__.origin
        exec(compile(self.sources[module.__name__], origin, "exec"), module.__dict__)  # noqa: S102


def load_collector(
    collector_dir: str | Path, hashes: Mapping[str, str] | None = None
) -> tuple[Callable[[str], object], Callable[[object], object]]:
    """Return ``(parse, validate)`` from a hash-pinned collector directory.

    Every file named in ``hashes`` (default ``COLLECTOR_HASHES``) must exist and
    match its SHA-256 before any code runs. ``measure.py`` is tried first, then
    ``cli.py``; the first one exposing ``parse``, ``validate`` and
    ``validate_request_schema`` wins. Pinned modules may import each other; no
    other module is loaded from the directory.
    """
    pins = COLLECTOR_HASHES if hashes is None else hashes
    directory = Path(collector_dir)
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("invalid collector directory")
    sources = {name: _read_pinned(directory / name, expected) for name, expected in pins.items()}
    order = [name.removesuffix(".py") for name in COLLECTOR_ENTRY_POINTS if name in sources]
    if not order:
        raise ValueError("no collector entry point pinned")
    finder = _PinnedFinder(directory, sources)
    saved = {stem: sys.modules.pop(stem, None) for stem in finder.sources}
    sys.meta_path.insert(0, finder)
    try:
        for stem in order:
            module = importlib.import_module(stem)
            if all(callable(getattr(module, attr, None)) for attr in COLLECTOR_API):
                return module.parse, module.validate
    finally:
        sys.meta_path.remove(finder)
        for stem in finder.sources:
            sys.modules.pop(stem, None)
            if saved[stem] is not None:
                sys.modules[stem] = saved[stem]
    raise ValueError("collector does not provide the required API")
