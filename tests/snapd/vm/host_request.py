"""Validate and publish a request exported by an offline guest."""

import hashlib
import hmac
import os
import secrets
import stat
import struct
from pathlib import Path
from typing import BinaryIO

import lab_request
import request

MAX_REQUEST = 16 * 1024 * 1024
MAX_SERIAL = 8 * 1024 * 1024


def read_frame(source: BinaryIO) -> bytes:
    header = source.read(40)
    if len(header) != 40:
        raise ValueError("invalid frame")
    length = struct.unpack(">Q", header[:8])[0]
    if not 0 < length <= MAX_REQUEST:
        raise ValueError("invalid frame")
    payload = source.read(length)
    if (len(payload) != length or source.read(1)
            or not hmac.compare_digest(hashlib.sha256(payload).digest(), header[8:])):
        raise ValueError("invalid frame")
    return payload


def _read_file(path: Path, limit: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            raise ValueError("invalid input")
        data = source.read(limit + 1)
        after = os.fstat(source.fileno())
        def fields(s):
            return s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns

        if len(data) != before.st_size or len(data) > limit or fields(before) != fields(after):
            raise ValueError("invalid input")
        return data


def _serial_ok(path: Path) -> None:
    data = _read_file(path, MAX_SERIAL)
    if not data.endswith(b"\n"):
        raise ValueError("invalid serial")
    marker = b"SNAPDLAB_BASE_EXIT"
    matches = []
    for raw in data.split(b"\n")[:-1]:
        line = raw.removesuffix(b"\r")
        if b"SNAPDLAB_BASE_" in line:
            matches.append(line)
    if matches != [marker + b"=0"]:
        raise ValueError("invalid serial")


def _validate(payload: bytes, media: Path) -> None:
    for directory in (media, media / "producer", media / "rpms", media / "collector"):
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError("invalid media")
    expected = {
        media / "producer/producer.py": request.PRODUCER_SHA256,
        media / "fedora45.asc": request.KEY_SHA256,
        **{media / "producer" / name: value
           for name, value in lab_request.HELPER_HASHES.items()},
        **{media / "rpms" / path.name: lab_request.RPM_HASHES[name]
           for name, path in zip(lab_request.RPM_NAMES, lab_request.RPMS)},
    }
    if any(lab_request.digest(path) != value for path, value in expected.items()):
        raise ValueError("invalid media")
    parse, validate = lab_request.load_collector(media / "collector")
    document = parse(payload.decode("utf-8"))
    validate(document)
    if document["rpms"] != lab_request.RPM_HASHES or document["policy_sha256"] != lab_request.POLICY_HASH:
        raise ValueError("invalid request")


def _publish(payload: bytes, destination: Path) -> None:
    fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    temporary = f".snapd_lab-{secrets.token_hex(16)}"
    created = False
    try:
        info = os.fstat(fd)
        if stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid():
            raise ValueError("invalid destination")
        file_fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                          0o600, dir_fd=fd)
        created = True
        with os.fdopen(file_fd, "wb") as target:
            target.write(payload)
            target.flush()
            os.fsync(target.fileno())
        os.link(temporary, destination.name, src_dir_fd=fd, dst_dir_fd=fd,
                follow_symlinks=False)
    finally:
        if created:
            os.unlink(temporary, dir_fd=fd)
        os.close(fd)


def accept_request(frame_path: Path, serial_path: Path, launcher_exit: int,
                   media_root: Path, output_path: Path) -> None:
    import io

    if type(launcher_exit) is not int or launcher_exit != 0:
        raise ValueError("request rejected")
    try:
        _serial_ok(serial_path)
        frame = _read_file(frame_path, MAX_REQUEST + 40)
        payload = read_frame(io.BytesIO(frame))
        _validate(payload, media_root)
        _publish(payload, output_path)
    except (ValueError, OSError, UnicodeError, KeyError, TypeError):
        raise ValueError("request rejected") from None
