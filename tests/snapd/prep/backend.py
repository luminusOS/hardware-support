import os
import platform
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path

import lab_request as lab
import request
import selection

WORK = Path("/run/snapd_lab-base-prep")
KEY = lab.MEDIA / "fedora45.asc"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(WORK),
       "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1"}


def run_guest(argv):
    return subprocess.run(
        argv, env=ENV, stdin=subprocess.DEVNULL, capture_output=True,
        check=False, timeout=300, close_fds=True,
    )


def settle_cloud_rpm(database):
    wal = Path(str(database) + "-wal")
    if os.path.lexists(str(database) + "-journal"):
        raise ValueError("RPM journal present")
    if os.path.lexists(wal):
        info = wal.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_size or not stat.S_ISREG(database.lstat().st_mode)):
            raise ValueError("unsafe RPM database state")
        # Fedora Cloud ships an empty WAL. SQLite owns its locks and removes it on last close.
        with closing(sqlite3.connect(database.as_uri() + "?mode=rw", uri=True, timeout=0)) as db:
            if db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() != (0, 0, 0):
                raise ValueError("RPM checkpoint refused")
    quiescent(database)


def quiescent(database):
    for suffix in ("-wal", "-journal"):
        if os.path.lexists(str(database) + suffix):
            raise ValueError("RPM database not quiescent")
    info = database.lstat()
    if not stat.S_ISREG(info.st_mode) or not info.st_size:
        raise ValueError("missing RPM database")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def private_rpm(database, work):
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        root = Path(temporary)
        snapshot = root / "rpmdb"
        snapshot.mkdir(mode=0o700)
        signature = quiescent(database)
        shutil.copyfile(database, snapshot / database.name)
        if quiescent(database) != signature:
            raise ValueError("RPM database changed during copy")
        yield ("rpm", "--noplugins", "--dbpath", str(snapshot),
               "--define", "_keyring rpmdb",
               "--define", f"_rpmlock_path {root}/rpm.lock",
               "--define", f"_keyring_lockpath {root}/keyring.lock")


def meets_minimum(provisions, name, minimum):
    floor = tuple(map(int, minimum.split(".")))
    for line in provisions.splitlines():
        key, sep, version = line.partition(" = ")
        if (key == name and sep
                and re.fullmatch(r"[0-9]+[.][0-9]+(?:-[a-zA-Z0-9.]+)?", version)
                and tuple(map(int, version.partition("-")[0].split("."))) >= floor):
            return True
    return False


class Backend:
    def __init__(self, *, run=run_guest, database=Path(request.DATABASE), work=WORK):
        self.run = run
        self.database = database
        self.work = work
        self._allowed = None

    def checked(self, *argv):
        result = self.run(argv)
        if result.returncode != 0:
            raise ValueError(f"{argv[0]} failed")
        return result.stdout.decode("utf-8")

    def check_environment(self):
        if os.geteuid() != 0 or platform.machine() != "x86_64":
            raise lab.LabFailure("not a laboratory guest", reason="env_identity")
        if self.checked("systemd-detect-virt", "--vm").strip() not in ("kvm", "qemu"):
            raise lab.LabFailure("virtual machine required", reason="env_virt")
        release = platform.freedesktop_os_release()
        if release.get("ID") != "fedora" or release.get("VERSION_ID") != "45":
            raise lab.LabFailure("expected Fedora 45", reason="env_release")
        if Path("/sys/fs/selinux/enforce").read_text().strip() != "1":
            raise lab.LabFailure("enforcement required", reason="env_enforcing")
        if {p.name for p in Path("/sys/class/net").iterdir()} != {"lo"}:
            raise lab.LabFailure("guest must be offline", reason="env_network")
        if (not lab.MEDIA.is_mount() or lab.MEDIA.resolve() != lab.MEDIA
                or not os.statvfs(lab.MEDIA).f_flag & os.ST_RDONLY):
            raise lab.LabFailure("read-only media required", reason="env_mounts")
        if (lab.digest(KEY) != request.KEY_SHA256
                or any(lab.digest(path) != lab.RPM_HASHES[name]
                       for name, path in zip(lab.RPM_NAMES, lab.RPMS, strict=True))):
            raise ValueError("unverified guest inputs")
        settle_cloud_rpm(self.database)
        self.work.mkdir(mode=0o700, exist_ok=True)
        info = self.work.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("private work directory required")

    def observe(self, phase):
        self._allowed = None
        with private_rpm(self.database, self.work) as rpm:
            names = self.checked(*rpm, "-qa", "--qf", "%{NAME}\n").splitlines()
            installed = frozenset(names)
            if not installed or "" in installed or installed & selection.TRIO:
                raise ValueError("empty inventory or snapd already installed")
            modules = self.checked("semodule", "-l").splitlines()
            if not modules or any(not row.split() or row.split()[0] == "snappy" for row in modules):
                raise ValueError("snappy policy absence not confirmed")
            satisfied = set()
            for dependency in (*selection.REQUIREMENTS, "kmod(squashfs.ko)", "squashfuse", "fuse"):
                name, _, minimum = dependency.partition(" >= ")
                result = self.run((*rpm, "-q", "--whatprovides", name, "--qf", "%{NAME}\n"))
                if result.returncode == 1 and not result.stderr:
                    continue
                providers = result.stdout.decode("utf-8").splitlines()
                if (result.returncode or result.stderr or not providers
                        or not set(providers) <= installed):
                    raise ValueError("unreliable provider inventory")
                if minimum:
                    provisions = self.checked(*rpm, "-q", "--whatprovides", name, "--provides")
                    if not meets_minimum(provisions, name, minimum):
                        continue
                satisfied.add(dependency)
        facts = selection.Facts(frozenset(satisfied), installed, True, False)
        if phase == "before":
            command = selection.select_support(facts).dnf_argv
            if command:
                self._allowed = (command[0], "-y", *command[1:])
        return facts

    def transaction(self, argv):
        if self._allowed is None or argv != self._allowed:
            raise ValueError("unexpected support transaction")
        self._allowed = None
        self.check_environment()
        config = self.work / "dnf.conf"
        repos = self.work / "repos"
        repos.mkdir(mode=0o700)
        try:
            with config.open("x", encoding="ascii") as stream:
                stream.write(f"[main]\nreposdir={repos}\nplugins=0\npkg_gpgcheck=1\n"
                             "localpkg_gpgcheck=1\ninstall_weak_deps=0\n")
            try:
                self.checked(argv[0], f"--setopt=snapd_lab.gpgkey={KEY.as_uri()}", *argv[1:])
            finally:
                config.unlink()
        finally:
            repos.rmdir()

    def check_dependencies(self):
        with private_rpm(self.database, self.work) as rpm:
            self.checked(*rpm, "--import", str(KEY))
            self.checked(*rpm, "-i", "--test", "--noscripts", "--notriggers",
                         *map(str, lab.RPMS))
        quiescent(self.database)
