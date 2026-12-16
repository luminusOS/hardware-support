import fcntl
import hashlib
import hmac
import os
import re
import secrets
import stat
from collections.abc import Callable
from dataclasses import dataclass
from typing import BinaryIO, Self

NAME = "luminusos-snapd.raw"
RECOVERY_PREFIX = ".snapd-recovery-"
STAGING_PREFIX = ".snapd-projecting-"
MIN_SIZE = 4
CHUNK = 1 << 20
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
FILE_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
DIGEST = re.compile(r"[0-9a-f]{64}")


class RevocationError(RuntimeError):
    def __init__(self, message: str, recovery_name: str | None = None) -> None:
        super().__init__(message)
        self.recovery_name = recovery_name


class PinnedFd(int):
    sources = None


@dataclass
class Identity:
    fd: int
    device: int
    inode: int
    size: int
    digest: str

    def __post_init__(self) -> None:
        if type(self.fd) is int:
            self.fd = PinnedFd(self.fd)

    def close(self) -> None:
        fd, self.fd = self.fd, -1
        if fd >= 0:
            os.close(fd)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


@dataclass(frozen=True)
class Withdrawal:
    recovery_name: str

    def __post_init__(self) -> None:
        if (type(self.recovery_name) is not str
                or not self.recovery_name.startswith(RECOVERY_PREFIX)
                or "/" in self.recovery_name):
            raise ValueError("recovery name invalid")


def _directory(path: object) -> int:
    return os.open(path, DIRECTORY_FLAGS)


def _lock_sources(dir_fd: int) -> None:
    try:
        fcntl.flock(dir_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as error:
        raise RevocationError("extension sources are busy") from error


def _expectation(size: object, digest: object) -> None:
    if (type(size) is not int or size < MIN_SIZE
            or type(digest) is not str or DIGEST.fullmatch(digest) is None):
        raise ValueError("size or digest invalid")


def _verify(fd: int, size: int, digest: str) -> None:
    _expectation(size, digest)
    if os.fstat(fd).st_size != size:
        raise ValueError("size mismatch")
    hasher = hashlib.sha256()
    offset = 0
    while offset < size:
        chunk = os.pread(fd, min(CHUNK, size - offset), offset)
        if not chunk:
            raise ValueError("object shorter than recorded size")
        hasher.update(chunk)
        offset += len(chunk)
    if not hmac.compare_digest(hasher.hexdigest(), digest):
        raise ValueError("digest mismatch")


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def _copy(stream: BinaryIO, fd: int, size: int, digest: str) -> None:
    hasher = hashlib.sha256()
    remaining = size
    while remaining:
        chunk = stream.read(min(CHUNK, remaining))
        if type(chunk) is not bytes or not chunk:
            raise ValueError("stream shorter than declared size")
        hasher.update(chunk)
        _write_all(fd, chunk)
        remaining -= len(chunk)
    if stream.read(1):
        raise ValueError("stream longer than declared size")
    if not hmac.compare_digest(hasher.hexdigest(), digest):
        raise ValueError("stream digest mismatch")
    os.fsync(fd)


def _unlink_quietly(name: str, dir_fd: int) -> None:
    try:
        os.unlink(name, dir_fd=dir_fd)
    except FileNotFoundError:
        pass


def project(public: object, stream: BinaryIO, size: int, digest: str, *,
            enabled: bool) -> Identity:
    if enabled is not True:
        raise ValueError("projection disabled")
    _expectation(size, digest)
    dir_fd = _directory(public)
    try:
        _lock_sources(dir_fd)
        staging = STAGING_PREFIX + secrets.token_hex(16)
        fd = os.open(staging, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o444, dir_fd=dir_fd)
        try:
            _copy(stream, fd, size, digest)
            _verify(fd, size, digest)
            os.link(staging, NAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd, follow_symlinks=False)
        finally:
            try:
                os.close(fd)
            finally:
                _unlink_quietly(staging, dir_fd)
        return _open_published(dir_fd, size, digest)
    finally:
        os.close(dir_fd)


def _open_published(dir_fd: int, size: int, digest: str) -> Identity:
    fd = os.open(NAME, FILE_FLAGS, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("published object is not a single regular file")
        _verify(fd, size, digest)
        os.fsync(dir_fd)
        return Identity(fd, info.st_dev, info.st_ino, size, digest)
    except BaseException:
        os.close(fd)
        raise


def _same_object(identity: Identity) -> None:
    info = os.fstat(identity.fd)
    if (not stat.S_ISREG(info.st_mode)
            or (info.st_dev, info.st_ino) != (identity.device, identity.inode)):
        raise ValueError("identity descriptor mismatch")
    _verify(identity.fd, identity.size, identity.digest)


def _same_entry(dir_fd: int, name: str, identity: Identity) -> None:
    info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    if (not stat.S_ISREG(info.st_mode)
            or (info.st_dev, info.st_ino) != (identity.device, identity.inode)):
        raise ValueError("directory entry is not the identified object")


def require_published(public: object, identity: Identity) -> None:
    if type(identity) is not Identity:
        raise ValueError("identity invalid")
    dir_fd = _directory(public)
    try:
        _same_object(identity)
        _same_entry(dir_fd, NAME, identity)
    finally:
        os.close(dir_fd)


def withdraw(public: object, identity: Identity, refresh: Callable[[], object], *,
             before_withdraw: Callable[[], object] | None = None,
             before_refresh: Callable[[str], object] | None = None) -> Withdrawal:
    if type(identity) is not Identity:
        raise ValueError("identity invalid")
    dir_fd = _directory(public)
    try:
        _lock_sources(dir_fd)
        recovery = None
        try:
            _same_object(identity)
            _same_entry(dir_fd, NAME, identity)
            if before_withdraw is not None:
                before_withdraw()
            candidate = RECOVERY_PREFIX + secrets.token_hex(16)
            os.link(NAME, candidate, src_dir_fd=dir_fd, dst_dir_fd=dir_fd,
                    follow_symlinks=False)
            recovery = candidate
            _same_entry(dir_fd, recovery, identity)
            _same_entry(dir_fd, NAME, identity)
            os.unlink(NAME, dir_fd=dir_fd)
            os.fsync(dir_fd)
        except (OSError, ValueError) as error:
            raise RevocationError("withdrawal failed; existing names retained",
                                  recovery) from error
        try:
            if before_refresh is not None:
                before_refresh(recovery)
        except (OSError, ValueError) as error:
            raise RevocationError("source set changed; refresh blocked, recovery retained",
                                  recovery) from error
        try:
            confirmed = refresh()
        except Exception as error:
            raise RevocationError("refresh failed; recovery name retained",
                                  recovery) from error
        if confirmed is not True:
            raise RevocationError("refresh not confirmed; recovery name retained", recovery)
        return Withdrawal(recovery)
    finally:
        os.close(dir_fd)
