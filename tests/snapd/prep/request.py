"""Injected request boundary. No real runner or publication is supplied."""

from collections.abc import Callable
from typing import Protocol

DATABASE = "/usr/lib/sysimage/rpm/rpmdb.sqlite"
KEY_SHA256 = "846912c73a910dab32da8ef0c0d68cb89d11ff514f598d2d1dd96d04d58b2425"
PRODUCER_SHA256 = "8cfd1fa620d70994b032f095d143319a774c6a149d02b453e3872ce92b6380ad"
TOOLS = ("python3", "gpg", "rpm", "rpmkeys", "rpm2cpio")


class RequestIO(Protocol):
    def exists(self, path: str) -> bool: ...
    def check_base(self) -> None: ...
    def missing_tools(self, tools: tuple[str, ...]) -> list[str]: ...
    def input_hashes(self, producer: str, key: str, rpms: tuple[str, ...]) -> dict[str, str]: ...
    def run_request(self, argv: tuple[str, ...]) -> tuple[int, bytes]: ...


def measurement_request(
    io: RequestIO,
    validator: Callable[[bytes, dict[str, str]], bool],
    *,
    producer: str,
    key: str,
    rpms: tuple[str, str, str],
    destination: str,
) -> bytes:
    if any(io.exists(DATABASE + suffix) for suffix in ("-wal", "-journal")):
        raise ValueError("RPM database not quiescent")
    if io.exists(destination):
        raise ValueError("destination already exists")
    if len(set(rpms)) != 3:
        raise ValueError("three distinct RPM inputs required")
    missing = io.missing_tools(TOOLS)
    if missing:
        raise ValueError(f"missing request tools: {', '.join(missing)}")
    io.check_base()
    hashes = io.input_hashes(producer, key, rpms)
    if hashes.get("key") != KEY_SHA256 or hashes.get("producer") != PRODUCER_SHA256:
        raise ValueError("unverified producer or Fedora key")
    if any(io.exists(DATABASE + suffix) for suffix in ("-wal", "-journal")):
        raise ValueError("RPM database not quiescent")
    argv = (
        "/usr/bin/python3", producer, "measurement-request", "--base", "/",
        "--fedora-key", key, "--rpm", rpms[0], "--rpm", rpms[1], "--rpm", rpms[2],
    )
    status, output = io.run_request(argv)
    if status != 0:
        raise ValueError("measurement-request subprocess failed")
    if not output or validator(output, hashes) is not True:
        raise ValueError("invalid measurement-request output")
    return output
