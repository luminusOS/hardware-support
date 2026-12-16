import hashlib
import os
import stat
import struct
import subprocess
import sys
from pathlib import Path

import backend
import guest_request
import lab_request as lab
import orchestration

SERIAL = Path("/dev/ttyS0")
CONFIRM = "--confirm-laboratory-stage-channel"


def open_channel(ports=Path("/sys/class/virtio-ports")):
    found = [port for port in ports.glob("vport*p*")
             if (port / "name").read_text().strip() == lab.CHANNEL_NAME]
    if len(found) != 1:
        raise ValueError("unique request channel required")
    port = found[0]
    device = Path("/dev") / port.name
    major, minor = map(int, (port / "dev").read_text().strip().split(":"))
    fd = os.open(device, os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NOCTTY)
    info = os.fstat(fd)
    if not stat.S_ISCHR(info.st_mode) or info.st_rdev != os.makedev(major, minor):
        os.close(fd)
        raise ValueError("unexpected channel device")
    return os.fdopen(fd, "wb")


def write_frame(channel, payload):
    if type(payload) is not bytes or not 1 <= len(payload) <= lab.MAX_REQUEST:
        raise ValueError("invalid request length")
    header = struct.pack(">Q", len(payload)) + hashlib.sha256(payload).digest()
    for block in (header, payload):
        if channel.write(block) != len(block):
            raise OSError("short frame write")
    channel.flush()


def export(io, channel, report):
    def stage(name):
        report(lab.STAGE_PREFIX + name + "\n")

    stage("guard")
    io.base.check_environment()
    backend.quiescent(io.base.database)
    if io.exists(io.destination):
        raise lab.LabFailure("destination exists", reason="guard_destination")
    stage("prepare")
    orchestration.prepare(io.base, confirmed=True)
    stage("produce")
    payload = io.produce(stage)
    if (lab.MEDIA / "prep/exercise.py").is_file():
        from exercise import exercise
        exercise(io, payload)
    stage("transfer")
    write_frame(channel, payload)
    stage("complete")


def main(argv):
    if argv not in ([], [CONFIRM]) or (not argv and os.path.lexists(SERIAL)):
        return 2

    def report(line):
        if argv:
            data = line.encode("ascii")
            if os.write(3, data) != len(data):
                raise OSError("incomplete diagnostic")

    try:
        if argv:
            target = SERIAL.lstat()
            inherited = os.fstat(3)
            if not stat.S_ISCHR(target.st_mode) or not os.path.samestat(target, inherited):
                return 1
        with open_channel() as channel:
            export(guest_request.GuestIO(backend.Backend()), channel, report)
    except lab.LabFailure as error:
        if error.reason in lab.FAIL_REASONS:
            report(lab.FAIL_PREFIX + error.reason + "\n")
        return 1
    except (ValueError, OSError, subprocess.SubprocessError, ImportError):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
