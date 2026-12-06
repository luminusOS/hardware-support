"""Validate vendor notices before the candidate is assembled."""

import hashlib
import os
import stat
import tarfile
from pathlib import Path

VENDOR_NOTICES = {
    "NVIDIA-LICENSE": "LICENSE",
    "NVIDIA-acknowledgements.html": "html/acknowledgements.html",
    "NVIDIA-supported-gpus-LICENSE": "supported-gpus/LICENSE",
}
NOTICE_LIMIT = 4 << 20


def extract_copying(archive, destination, expected):
    try:
        with tarfile.open(archive, "r:gz") as tar:
            selected = []
            for member in tar:
                parts = member.name.split("/")
                if parts[-1] != "COPYING":
                    continue
                if (len(parts) != 2 or any(part in ("", ".", "..") for part in parts)
                        or not member.isfile() or not 0 < member.size <= NOTICE_LIMIT):
                    raise ValueError("unsafe COPYING member")
                selected.append(member)
            if len(selected) != 1:
                raise ValueError("expected one COPYING member")
            stream = tar.extractfile(selected[0])
            data = stream.read(NOTICE_LIMIT + 1)
            if len(data) != selected[0].size or hashlib.sha256(data).hexdigest() != expected:
                raise ValueError("COPYING digest mismatch")
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(data)
    except (OSError, tarfile.TarError) as error:
        raise ValueError("cannot extract COPYING") from error


def validate_vendor_notices(root, pins):
    root = Path(root)
    result = {}
    for name, relative in VENDOR_NOTICES.items():
        path = root / relative
        current = root
        for part in Path(relative).parts:
            current = current / part
            if current.is_symlink():
                raise ValueError("notice path contains symlink")
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as file:
                info = os.fstat(file.fileno())
                if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= NOTICE_LIMIT:
                    raise ValueError("invalid notice file")
                digest = hashlib.sha256(file.read(NOTICE_LIMIT + 1)).hexdigest()
        except OSError as error:
            raise ValueError("cannot read notice") from error
        if digest != pins[name]:
            raise ValueError("notice digest mismatch")
        result[name] = path
    return result
