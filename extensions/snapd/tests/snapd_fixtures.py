"""Synthetic inputs shared by the snapd producer tests. No real RPM is used."""

import bz2
import hashlib
import importlib.util
import io
import stat
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KEY = b"synthetic fedora key"
OS_RELEASE = b'ID=fedora\nVERSION_ID="45"\n'
POLICY_RAW = b"synthetic selinux policy module " * 64
POLICY_BZ2 = bz2.compress(POLICY_RAW)
BLOBS = {
    "snap-confine": b"synthetic rpm snap-confine",
    "snapd": b"synthetic rpm snapd",
    "snapd-selinux": b"synthetic rpm snapd-selinux",
}
DIRECTORY = stat.S_IFDIR
REGULAR = stat.S_IFREG
LINK = stat.S_IFLNK


def load(name: str, relative: str):
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, ROOT / relative)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


producer = load("snapd_fixture_producer", "producer.py")
image = producer.image


def item(path, kind="file", perm=0o644, content=b"", target="", user="root", group="root"):
    base = {"directory": DIRECTORY, "file": REGULAR, "symlink": LINK}[kind]
    return producer.PayloadEntry(path, kind, base | perm, user, group, content, target)


def payloads(policy: bytes = POLICY_BZ2) -> dict[str, list]:
    return {
        "snap-confine": [
            item("/usr", "directory", 0o755),
            item("/usr/libexec", "directory", 0o755),
            item("/usr/libexec/snapd", "directory", 0o755),
            item("/usr/libexec/snapd/snap-confine", perm=0o4755, content=b"confine"),
            item("/var/lib/snapd", "directory", 0o755),
        ],
        "snapd": [
            item("/usr/bin/snap", perm=0o755, content=b"snap client"),
            item("/usr/bin/snapctl", "symlink", 0o777, target="../libexec/snapd/snapctl"),
            item("/usr/libexec/snapd/snapd", perm=0o4750, content=b"daemon"),
            item("/usr/libexec/snapd/snapctl", perm=0o755, content=b"ctl"),
            item("/usr/lib/systemd/system/snapd.service", content=b"[Service]\n"),
            item("/usr/share/rpm", "directory", 0o755),
            item("/usr/share/rpm/macros.snapd", content=b"%snapd 1\n"),
            item("/etc/profile.d/snapd.sh", content=b"export PATH\n"),
            item("/snap", "symlink", 0o777, target="/var/lib/snapd/snap"),
        ],
        "snapd-selinux": [
            item("/usr/share/selinux/packages/snappy.pp.bz2", content=policy),
            item("/usr/share/doc/snapd-selinux/README", content=b"doc\n"),
        ],
    }


class FakeRpm:
    def __init__(self, tree=None, *, key: bytes = KEY, nevras=None) -> None:
        self.tree = tree if tree is not None else payloads()
        self.key = key
        self.nevras = dict(producer.RPM_NEVRAS if nevras is None else nevras)
        self.calls: list[tuple] = []

    def authenticate(self, key, rpms):
        self.calls.append(("authenticate", key, tuple(rpms)))
        if key != self.key:
            raise producer.ProducerError("RPM authentication failed")
        result = []
        for blob in rpms:
            names = [name for name, value in BLOBS.items() if value == blob]
            if not names:
                raise producer.ProducerError("RPM authentication failed")
            result.append(producer.RpmIdentity(names[0], self.nevras[names[0]]))
        return result

    def payload(self, rpm):
        self.calls.append(("payload", rpm))
        name = next(name for name, value in BLOBS.items() if value == rpm)
        return list(self.tree[name])


def _escape(value: bytes) -> str:
    return "0t" + "".join(
        chr(byte) if 0x20 <= byte < 0x7F and byte != 0x5C else f"\\{byte:03o}"
        for byte in value
    )


class FakeSquash:
    """Parses the produced TAR with ``tarfile`` and mimics ``unsquashfs -pf``."""

    def __init__(self, transform=None, fail: bool = False) -> None:
        self.tar = b""
        self.transform = transform
        self.fail = fail

    def create(self, chunks, output):
        self.tar = b"".join(chunks)
        if self.fail:
            raise image.ImageError("synthetic backend failure")
        Path(output).write_bytes(b"synthetic squashfs " + hashlib.sha256(self.tar).digest())

    def members(self):
        with tarfile.open(fileobj=io.BytesIO(self.tar), mode="r:") as archive:
            return [
                (member, archive.extractfile(member).read() if member.isreg() else b"")
                for member in archive.getmembers()
            ]

    def pseudo(self, path):
        lines = ["/ D 0 755 0 0"]
        data = b""
        for member, content in self.members():
            head = f"{member.name} %s 0 {member.mode:o} {member.uid} {member.gid}"
            if member.isdir():
                lines.append(head % "D")
            elif member.issym():
                lines.append(head % "S" + f" {member.linkname}")
            else:
                lines.append(head % "R" + f" {len(content)} {len(data)} 0")
                data += content
            for key, value in member.pax_headers.items():
                if key.startswith("SCHILY.xattr."):
                    raw = value.encode("utf-8", "surrogateescape")
                    lines.append(f"{member.name} x {key[13:]}={_escape(raw)}")
        listing = ("\n".join(lines) + "\n#\n# START OF DATA - DO NOT MODIFY\n#\n").encode()
        listing += data
        return self.transform(listing) if self.transform else listing


def cpio_member(name: str, mode: int, content: bytes = b"", *, inode: int = 1,
                links: int = 1) -> bytes:
    encoded = name.encode() + b"\0"
    fields = (inode, mode, 0, 0, links, 0, len(content), 0, 0, 0, 0, len(encoded), 0)
    out = b"070701" + b"".join(b"%08X" % value for value in fields) + encoded
    out += b"\0" * (-len(out) % 4) + content
    return out + b"\0" * (-len(out) % 4)


def cpio_archive(*members: bytes, tail: bytes = b"") -> bytes:
    return b"".join(members) + cpio_member("TRAILER!!!", 0) + tail


def write_inputs(directory: Path) -> dict:
    paths = {}
    for name, blob in BLOBS.items():
        path = directory / f"{name}.rpm"
        path.write_bytes(blob)
        paths[name] = str(path)
    key = directory / "fedora.asc"
    key.write_bytes(KEY)
    release = directory / "os-release"
    release.write_bytes(OS_RELEASE)
    return {"rpms": paths, "key": str(key), "os_release": release}


def rpm_arguments(paths: dict) -> list[str]:
    return [argument for name in producer.RPM_NAMES for argument in ("--rpm", paths[name])]
