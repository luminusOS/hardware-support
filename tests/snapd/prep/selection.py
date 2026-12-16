"""Pure planning data for a separate, disposable Fedora Cloud measurement VM."""

from dataclasses import dataclass


class SelectionError(ValueError):
    pass


TRIO = frozenset({"snapd", "snap-confine", "snapd-selinux"})
REQUIREMENTS = {
    "/bin/sh": "bash",
    "/usr/bin/bash": "bash",
    "/usr/bin/sh": "bash",
    "bash-completion": "bash-completion",
    "libresolv.so.2()(64bit)": "glibc",
    "rtld(GNU_HASH)": "glibc",
    "libc.so.6(GLIBC_2.34)(64bit)": "glibc",
    "libc.so.6(GLIBC_2.38)(64bit)": "glibc",
    "libcap.so.2()(64bit)": "libcap",
    "libgcc_s.so.1()(64bit)": "libgcc",
    "libgcc_s.so.1(GCC_3.0)(64bit)": "libgcc",
    "libgcc_s.so.1(GCC_3.3.1)(64bit)": "libgcc",
    "libseccomp.so.2()(64bit)": "libseccomp",
    "libselinux.so.1()(64bit)": "libselinux",
    "libselinux.so.1(LIBSELINUX_1.0)(64bit)": "libselinux",
    "libudev.so.1()(64bit)": "systemd-libs",
    "libudev.so.1(LIBUDEV_183)(64bit)": "systemd-libs",
    "squashfs-tools": "squashfs-tools",
    "systemd": "systemd",
    "xdelta": "xdelta",
    "libselinux-utils": "libselinux-utils",
    "policycoreutils": "policycoreutils",
    "policycoreutils-python-utils": "policycoreutils-python-utils",
    "selinux-policy >= 42.10": "selinux-policy",
    "selinux-policy-base >= 42.10": "selinux-policy",
}


@dataclass(frozen=True)
class Facts:
    satisfied: frozenset[str]
    installed: frozenset[str]
    inventory_complete: bool
    snappy_present: bool | None


@dataclass(frozen=True)
class Intent:
    repository: str = "file:///mnt/snapd_lab/rpms"
    rpm_signature: str = "required Fedora 45"
    weak_dependencies: bool = False
    excluded_packages: tuple[str, ...] = ("snapd", "snap-confine", "snapd-selinux")


@dataclass(frozen=True)
class Selection:
    packages: tuple[str, ...]
    intent: Intent
    dnf_argv: tuple[str, ...] | None = None


def _build_argv(packages: tuple[str, ...]) -> tuple[str, ...] | None:
    allowed = frozenset(REQUIREMENTS.values()) | {"squashfuse", "fuse"}
    if not isinstance(packages, tuple) or any(
        not isinstance(package, str) or package not in allowed for package in packages
    ) or len(set(packages)) != len(packages):
        raise SelectionError("invalid support package name")
    if not packages:
        return None
    return (
        "dnf5",
        "--config=/run/snapd_lab-base-prep/dnf.conf",
        "--no-plugins",
        "--repofrompath=snapd_lab,file:///mnt/snapd_lab/rpms",
        "--repo=snapd_lab",
        "--setopt=snapd_lab.pkg_gpgcheck=1",
        "--setopt=localpkg_gpgcheck=1",
        "--setopt=install_weak_deps=0",
        "--setopt=tsflags=",
        "--exclude=snapd,snap-confine,snapd-selinux",
        "install",
    ) + packages


def select_support(facts: Facts) -> Selection:
    if not isinstance(facts, Facts):
        raise SelectionError("expected Facts")
    if type(facts.inventory_complete) is not bool or facts.inventory_complete is not True:
        raise SelectionError("complete installed package inventory required")
    if facts.snappy_present is not False:
        raise SelectionError("absence of snappy module must be confirmed")
    if not isinstance(facts.installed, frozenset) or not isinstance(facts.satisfied, frozenset):
        raise SelectionError("installed and satisfied must be frozensets")
    if not all(isinstance(x, str) for x in facts.installed | facts.satisfied):
        raise SelectionError("facts must contain strings")
    if TRIO & facts.installed:
        raise SelectionError("trio package installed")
    needed = {pkg for requirement, pkg in REQUIREMENTS.items()
              if requirement not in facts.satisfied}
    if "kmod(squashfs.ko)" not in facts.satisfied:
        needed.update(name for name in ("squashfuse", "fuse")
                      if name not in facts.satisfied)
    conflicts = needed & facts.installed
    if conflicts:
        raise SelectionError("installed candidate does not satisfy all required capabilities: "
                             + ", ".join(sorted(conflicts)))
    packages = tuple(sorted(needed))
    return Selection(packages, Intent(), _build_argv(packages))


def validate_post_transaction(facts: Facts) -> None:
    selection = select_support(facts)
    if selection.packages:
        raise SelectionError("required capabilities remain unsatisfied")
