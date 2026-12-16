import os
import stat
from dataclasses import dataclass

import projection

ROOTS = ("etc/extensions", "run/extensions", "var/lib/extensions",
         ".extra/sysext", ".extra/global_sysext")
PUBLIC_ROOT = "run/extensions"
VERSIONED_SUFFIX = ".raw.v"


@dataclass(frozen=True)
class Binding:
    root_fd: int
    root_id: tuple[int, int]
    public_id: tuple[int, int]


def _identity(fd: int) -> tuple[int, int]:
    info = os.fstat(fd)
    return info.st_dev, info.st_ino


def _absent(dir_fd: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return True
    return False


def _open_directory(parent_fd: int, name: str) -> int | None:
    if _absent(parent_fd, name):
        return None
    try:
        return os.open(name, projection.DIRECTORY_FLAGS, dir_fd=parent_fd)
    except OSError as error:
        raise ValueError(f"{name!r} is not a plain directory") from error


def _open_root(root_fd: int, path: str) -> int | None:
    current = os.dup(root_fd)
    try:
        for part in path.split("/"):
            following = _open_directory(current, part)
            os.close(current)
            current = -1
            if following is None:
                return None
            current = following
        result, current = current, -1
        return result
    finally:
        if current >= 0:
            os.close(current)


def _require_projection(dir_fd: int, fd: int, name: str) -> None:
    try:
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError as error:
        raise ValueError("projected extension absent") from error
    pinned = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode)
            or (info.st_dev, info.st_ino) != (pinned.st_dev, pinned.st_ino)):
        raise ValueError("projected extension is not the pinned object")


def _inspect_root(root: str, dir_fd: int | None, fd: int, public_name: str) -> list[str]:
    if dir_fd is None:
        if root == PUBLIC_ROOT:
            raise ValueError("public extension root absent")
        return []
    found = []
    for name in sorted(os.listdir(dir_fd)):
        if name.endswith(VERSIONED_SUFFIX) or f"{VERSIONED_SUFFIX}/" in name:
            raise ValueError(f"concurrent versioned extension in {root}")
        if root == PUBLIC_ROOT and name == public_name:
            found.append(name)
            continue
        raise ValueError(f"unexpected entry in {root}")
    if root == PUBLIC_ROOT:
        _require_projection(dir_fd, fd, public_name)
    return found


def _require_public_name(name: str) -> None:
    if name != projection.NAME and not (
            type(name) is str and name.startswith(projection.RECOVERY_PREFIX)
            and "/" not in name):
        raise ValueError("public entry name invalid")


def _walk(root_fd: int, fd: int, public_name: str) -> tuple[tuple[str, ...], tuple[int, int]]:
    _require_public_name(public_name)
    found: list[str] = []
    public_id = None
    for root in ROOTS:
        dir_fd = _open_root(root_fd, root)
        try:
            found.extend(f"{root}/{name}"
                         for name in _inspect_root(root, dir_fd, fd, public_name))
            if root == PUBLIC_ROOT and dir_fd is not None:
                public_id = _identity(dir_fd)
        finally:
            if dir_fd is not None:
                os.close(dir_fd)
    if found != [f"{PUBLIC_ROOT}/{public_name}"] or public_id is None:
        raise ValueError("source set differs from the single projected extension")
    return tuple(found), public_id


def inspect(root_fd: int, fd: int, name: str = projection.NAME) -> tuple[str, ...]:
    found, public_id = _walk(root_fd, fd, name)
    if type(fd) is projection.PinnedFd:
        fd.sources = Binding(root_fd, _identity(root_fd), public_id)
    return found


def recheck(public: object, fd: int, name: str = projection.NAME) -> tuple[str, ...]:
    binding = getattr(fd, "sources", None)
    if type(binding) is not Binding:
        raise ValueError("source set was never inspected for this descriptor")
    if _identity(binding.root_fd) != binding.root_id:
        raise ValueError("inspection root changed")
    found, public_id = _walk(binding.root_fd, fd, name)
    if public_id != binding.public_id:
        raise ValueError("run/extensions directory was replaced")
    public_fd = projection._directory(public)
    try:
        if _identity(public_fd) != public_id:
            raise ValueError("public directory is not the inspected run/extensions")
    finally:
        os.close(public_fd)
    return found
