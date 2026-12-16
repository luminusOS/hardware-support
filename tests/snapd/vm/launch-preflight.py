#!/usr/bin/python3
import sys

if __name__ == "__main__" and not sys.flags.isolated:
    raise SystemExit("isolated Python required")

import argparse
import hashlib
import os
import re
import resource
import selectors
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import time
import types
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LAB = ROOT.parent
PRODUCER = LAB.parents[1] / "extensions/snapd"
CIDATA_SHA256 = "0b27415fb076b9b8c47a3e11fff5949b5318bc3ff552e6c511e16d98970dec67"
QEMU = "/usr/bin/qemu-system-x86_64"
IMAGE_NAME = "Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2"
TIMEOUT = 1200
LIMIT = 8 * 1024 * 1024
VERIFIER_SHA256 = "07d16a83fe682127b79a431c7a1a011ea0fb9ee3cb59c950e41ab37eb16145a8"
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": str(ROOT)}
PREP = LAB / "prep"
PREP_FILES = {
    "guest_request.py": "0360543bf35f6f0ccb627e92b8c78ca752f4c980db784537867d9b8b72833f37",
    "lab_request.py": "15afc605490e6feee6c3f774d96b70720630ff96eb04bd555b58b7b1f4235985",
    "request.py": "1d7412591b99c661146f79c61bf86cfef8f55f1c431626f5b682f796a9992532",
    "backend.py": "b34ccf72a9696ce20042e0f33166c0d0af609cfbee9d5f946aa2b10ff526b8da",
    "orchestration.py": "65675081326b140b6e4ea70830779281ce733c6129b79387081c7a3d0f6a0a3e",
    "selection.py": "cca3122391ec93722ada007b6a847b20b34a1d2856f6cdf7cb05ad15276c295d",
}
PRODUCER_FILES = {
    "producer.py": "8cfd1fa620d70994b032f095d143319a774c6a149d02b453e3872ce92b6380ad",
    "release.py": "d0310fdddc16cdcbb72e3661be95df585721a2044f69a98fec2e0356c45c54f7",
    "image.py": "1fd8fc4ec9d9534041930656948ba401701d2146187a02d2ea975ff1c1d0db95",
}
COLLECTOR_FILES = {
    "cli.py": "1db5c25a23c1030a5d8320af58acd229b723b6f1e0d7c9a948ac9b6257d3b5f1",
    "measure.py": "8d41758a1cc4454d45235ab3fc4a224e93d2946117757bf911447bc3ee30496b",
}
EXPORT_HASH = "da9f93bce6733c78b42c20e3f378bb3ba4fb30e1fa9e9f081e00924f6e746a73"
HOST_HASH = "e70edd977136dc06d79f577724b1278b5c0fbb9f8688206fa70f5f7f9b60d235"
KEY_HASH = "846912c73a910dab32da8ef0c0d68cb89d11ff514f598d2d1dd96d04d58b2425"
MANIFEST_HASH = "44345441a894ff23c322ba8ed61f81c4e2171d6f9ee892cdb3f6ec9dbcdd9894"
FRAME_LIMIT = 16 * 1024 * 1024 + 40


@contextmanager
def trusted_host():
    specs = (("selection", PREP / "selection.py", PREP_FILES["selection.py"]),
             ("request", PREP / "request.py", PREP_FILES["request.py"]),
             ("lab_request", PREP / "lab_request.py", PREP_FILES["lab_request.py"]),
             ("host_request", ROOT / "host_request.py", HOST_HASH))
    previous = {name: sys.modules.get(name) for name, _, _ in specs}
    try:
        for name, path, expected in specs:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise RuntimeError("invalid trusted module")
                source = stream.read()
            if hashlib.sha256(source).hexdigest() != expected:
                raise RuntimeError("trusted module hash mismatch")
            module = types.ModuleType(name)
            sys.modules[name] = module
            exec(compile(source, str(path), "exec"), module.__dict__)  # noqa: S102
        yield sys.modules["host_request"].accept_request
    finally:
        for name, old in previous.items():
            if old is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = old


def qemu_limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def run_transport(cmd, env, socket_path, frame_path, serial_path):
    deadline = time.monotonic() + TIMEOUT
    proc = None
    connection = None
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(socket_path))
        listener.listen(1)
        listener.setblocking(False)
        try:
            with os.fdopen(os.open(frame_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as frame, \
                    os.fdopen(os.open(serial_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as serial:
                proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, env=env, start_new_session=True,
                                        preexec_fn=qemu_limits)  # noqa: PLW1509
                counts = {"serial": 0, "frame": 0}
                connected = False
                with selectors.DefaultSelector() as selector:
                    selector.register(listener, selectors.EVENT_READ, "listener")
                    selector.register(proc.stdout, selectors.EVENT_READ, "serial")
                    while selector.get_map():
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise RuntimeError("QEMU timeout")
                        events = selector.select(min(remaining, 0.2))
                        if not events and not connected and proc.poll() is not None:
                            raise RuntimeError("QEMU did not connect")
                        for key, _ in events:
                            if key.data == "listener":
                                connection, _ = listener.accept()
                                connection.setblocking(False)
                                selector.unregister(listener)
                                selector.register(connection, selectors.EVENT_READ, "frame")
                                connected = True
                                continue
                            chunk = os.read(key.fd, 65536)
                            if not chunk:
                                selector.unregister(key.fileobj)
                                continue
                            counts[key.data] += len(chunk)
                            limit = FRAME_LIMIT if key.data == "frame" else LIMIT
                            if counts[key.data] > limit:
                                raise RuntimeError(f"{key.data} output limit exceeded")
                            (frame if key.data == "frame" else serial).write(chunk)
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise RuntimeError("QEMU timeout")
                    return proc.wait(timeout=remaining)
        finally:
            if connection is not None:
                connection.close()
            if proc is not None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
                if proc.stdout is not None:
                    proc.stdout.close()


def qemu_command(image, cidata, frame, *, reboot=False, inputs=ROOT):
    return [QEMU, "-machine", "q35,accel=kvm", "-cpu", "host", "-smp", "2",
            "-m", "4096", "-display", "none", "-nic", "none", "-monitor", "none",
            "-serial", "stdio", *([] if reboot else ["-no-reboot"]),
            "-chardev", f"socket,id=snapdrequest,path={frame},server=off",
            "-device", "virtio-serial-pci",
            "-device", "virtserialport,chardev=snapdrequest,name=org.luminusos.snapd.request",
            "-drive", f"file={inputs / IMAGE_NAME},format=qcow2,if=virtio,snapshot=on",
            "-drive", f"file={image},format=raw,if=virtio,readonly=on",
            "-drive", f"file={cidata},format=raw,if=virtio,readonly=on"]


def interrupted(signum, _frame):
    raise RuntimeError(f"interrupted by signal {signum}")


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def verifier_sandbox_command(root):
    binaries = ("bash", "gpg", "rpm", "rpmkeys", "sha256sum", "cmp", "mkdir",
                "stat", "awk", "dirname", "mktemp", "rm", "sort", "cat")
    libraries = ("ld-linux-x86-64.so.2", "libacl.so.1", "libassuan.so.0",
                 "libbz2.so.1", "libc.so.6", "libcap.so.2", "libcrypto.so.4",
                 "libgcc_s.so.1", "libgcrypt.so.20", "libgmp.so.10",
                 "libgpg-error.so.0", "liblua-5.5.so", "liblzma.so.5",
                 "libm.so.6", "libmpfr.so.6", "libnpth.so.0", "libpcre2-8.so.0",
                 "libpopt.so.0", "libreadline.so.8", "librpm.so.10",
                 "librpm_sequoia.so.1", "librpmio.so.10", "libselinux.so.1",
                 "libsqlite3.so.0", "libstdc++.so.6", "libtinfo.so.6",
                 "libz.so.1", "libzstd.so.1")
    command = ["/usr/bin/bwrap", "--unshare-all", "--die-with-parent",
               "--new-session", "--tmpfs", "/", "--dir", "/usr",
               "--dir", "/usr/bin", "--dir", "/usr/lib", "--dir", "/lib64",
               "--dir", "/inputs",
               "--tmpfs", "/tmp", "--tmpfs", "/run", "--dev", "/dev",
               "--perms", "0700", "--dir", "/tmp/work"]
    for name in binaries:
        path = f"/usr/bin/{name}"
        command.extend(("--ro-bind", path, path))
    for name in libraries:
        source = Path("/lib64") / name
        command.extend(("--ro-bind", str(source.resolve(strict=True)), str(source)))
    command.extend(("--ro-bind", "/usr/lib/rpm", "/usr/lib/rpm"))
    for name in ("verify-inputs.sh", IMAGE_NAME, "Fedora-Cloud-45-1.4-x86_64-CHECKSUM",
                 "fedora.gpg", "rpm-manifest.sha256"):
        source = (ROOT if name in ("verify-inputs.sh", "rpm-manifest.sha256") else root) / name
        if source.is_symlink():
            raise RuntimeError("verifier input is a link")
        if source.exists():
            command.extend(("--ro-bind", str(source), f"/inputs/{name}"))
    rpms = root / "rpms-fedora"
    if rpms.is_symlink():
        raise RuntimeError("RPM set is a link")
    if rpms.is_dir():
        command.extend(("--dir", "/inputs/rpms-fedora"))
        for source in rpms.iterdir():
            if source.is_symlink() or not source.is_file():
                raise RuntimeError("invalid RPM set")
            command.extend(("--ro-bind", str(source), f"/inputs/rpms-fedora/{source.name}"))
    command.extend(("--clearenv", "--setenv", "PATH", "/usr/bin:/bin",
                    "--setenv", "LC_ALL", "C", "--setenv", "HOME", "/tmp/work",
                    "--setenv", "TMPDIR", "/tmp/work", "--chdir", "/inputs",
                    "/usr/bin/bash", "/inputs/verify-inputs.sh"))
    return command


def copy_regular(source, target):
    if source.is_symlink() or not source.is_file():
        raise RuntimeError(f"not a regular file: {source}")
    shutil.copyfile(source, target)


def pinned_copy(source, target, expected):
    copy_regular(source, target)
    if digest(target) != expected:
        raise RuntimeError(f"pinned hash mismatch: {source.name}")


def diagnostic_summary(serial):
    tools = []
    stages = []
    reasons = []
    stage_names = ("guard", "prepare", "produce", "validate", "transfer", "complete")
    valid_tools = {
        f"LUMINUS_LAB_TOOLS gpg={gpg} rpm2cpio={rpm}".encode("ascii"):
        f"LUMINUS_LAB_TOOLS gpg={gpg} rpm2cpio={rpm}"
        for gpg in (0, 1) for rpm in (0, 1)
    }
    stage_lines = [f"LUMINUS_LAB_STAGE {name}".encode("ascii") for name in stage_names]
    lines = serial.split(b"\n")
    for index, raw in enumerate(lines):
        complete = index < len(lines) - 1
        line = raw.removesuffix(b"\r") if complete else raw
        tool_candidate = b"LUMINUS_LAB_TOOL" in line
        stage_candidate = b"LUMINUS_LAB_STAG" in line
        reason_candidate = b"LUMINUS_LAB_FAIL" in line
        if tool_candidate:
            tools.append(line if complete else b"")
        if stage_candidate:
            stages.append(line if complete else b"")
        if reason_candidate:
            reasons.append(line if complete else b"")
        elif not complete and line and b"LUMINUS_LAB_FAIL".startswith(line):
            reasons.append(b"")
        if not tool_candidate and not stage_candidate and not reason_candidate and b"LUMINUS_LAB" in line:
            tools.append(b"")
            stages.append(b"")
            reasons.append(b"")
    tool_result = valid_tools.get(tools[0], "unknown") if len(tools) == 1 else "unknown"
    stage_result = "unknown"
    if stages and len(stages) <= len(stage_lines) and stages == stage_lines[:len(stages)]:
        stage_result = stage_names[len(stages) - 1]
    valid_reasons = {
        b"LUMINUS_LAB_FAIL environment": "environment",
        b"LUMINUS_LAB_FAIL inventory": "inventory",
        b"LUMINUS_LAB_FAIL module": "module",
        b"LUMINUS_LAB_FAIL providers": "providers",
        b"LUMINUS_LAB_FAIL selection": "selection",
        b"LUMINUS_LAB_FAIL guard_destination": "guard_destination",
        b"LUMINUS_LAB_FAIL guard_wal": "guard_wal",
        b"LUMINUS_LAB_FAIL guard_journal": "guard_journal",
        b"LUMINUS_LAB_FAIL child_launch": "child_launch",
        b"LUMINUS_LAB_FAIL child_destination": "child_destination",
        b"LUMINUS_LAB_FAIL child_exists": "child_exists",
        b"LUMINUS_LAB_FAIL child_wal": "child_wal",
        b"LUMINUS_LAB_FAIL child_journal": "child_journal",
        b"LUMINUS_LAB_FAIL env_identity": "env_identity",
        b"LUMINUS_LAB_FAIL env_virt": "env_virt",
        b"LUMINUS_LAB_FAIL env_release": "env_release",
        b"LUMINUS_LAB_FAIL env_mounts": "env_mounts",
        b"LUMINUS_LAB_FAIL env_enforcing": "env_enforcing",
        b"LUMINUS_LAB_FAIL env_network": "env_network",
    }
    reason = valid_reasons.get(reasons[0], "unknown") if len(reasons) == 1 else "unknown"
    return tool_result, stage_result, reason


def emit_diagnostic(serial_path, capture_complete):
    tools, stage, reason = "unknown", "unknown", "unknown"
    if capture_complete:
        try:
            with serial_path.open("rb") as source:
                serial = source.read(LIMIT + 1)
            if len(serial) <= LIMIT:
                tools, stage, reason = diagnostic_summary(serial)
        except OSError:
            pass
    try:
        print(f"diagnostic: tools={tools} stage={stage} reason={reason}", file=sys.stderr)
    except (OSError, ValueError):
        pass


def outcome_marker(markers):
    if not markers:
        return "absent"
    if len(markers) != 1:
        return "ambiguous"
    marker = markers[0]
    if marker == b"SNAPDLAB_BASE_EXIT=0":
        return "zero"
    if re.fullmatch(rb"SNAPDLAB_BASE_EXIT=[1-9][0-9]*", marker):
        return "nonzero"
    return "invalid"


def outcome_marker_bytes(serial):
    if not serial:
        return "unknown"
    lines = serial.split(b"\n")
    markers = [line.removesuffix(b"\r") for line in lines[:-1]
               if b"SNAPDLAB_BASE_" in line]
    tail = lines[-1]
    if tail and (b"SNAPDLAB_BASE_" in tail
                 or b"SNAPDLAB_BASE_".startswith(tail)):
        markers.append(b"")
    if len(markers) > 1:
        return "ambiguous"
    if not serial.endswith(b"\n"):
        return "invalid" if markers else "unknown"
    return outcome_marker(markers)


def emit_outcome(qemu, marker, capture, receiver):
    allowed = ({"unknown", "zero", "nonzero"},
               {"unknown", "absent", "invalid", "ambiguous", "zero", "nonzero"},
               {"unknown", "complete", "failed"},
               {"unknown", "accepted", "rejected"})
    values = tuple(value if value in choices else "unknown"
                   for value, choices in zip((qemu, marker, capture, receiver), allowed))
    try:
        print(f"outcome: qemu={values[0]} marker={values[1]} capture={values[2]} receiver={values[3]}",
              file=sys.stderr)
    except (OSError, ValueError):
        pass


EXERCISE_PINS = {
    "prep/exercise.py": "747aa03db32e84dad1da51e7821046624041053c0bceb11c9f909e4d343cb927",
    "units/systemd/system/snapd.service.d/90-luminusos-lab.conf": "d8aa2b33205b74fb4153f5f8871315c31e50cdd5e73d9bfe2e924dbc4a405b33",
    "units/systemd/system/snapd.socket.d/90-luminusos-lab.conf": "d8aa2b33205b74fb4153f5f8871315c31e50cdd5e73d9bfe2e924dbc4a405b33",
    "units/systemd/user/luminusos-snapd-stop@.service": "cf3221db0b8f0c1b4848f5b69809b3dcfbaed7960fdf22b45007f3104e0580cd",
    "units/sysupdate.d/snapd.feature": "f018c24c2e5677c7ca17531159308d08b4a0ee4a287a4c362195f426a2010f1b",
    "withdraw/_sources.py": "15910da45b948c0807f46c49df191d31539efccbfb7d3a707bf5aa5f2c25eb17",
    "withdraw/attempt.py": "e5ba0d2ce7269d489858b243f3a3072bb1563f5dc2fafeafa47c24f08e9be904",
    "withdraw/collector.py": "e6163105c44daf95f0790fc4a5878201757e550c1d46612b348b46c53efc65f8",
    "withdraw/coordinator.py": "3f9541338209cde0af17f02a29b88ae58e01e881fdac1e921f55c0f0e19cc0f6",
    "withdraw/evidence.py": "a7b7aeb71ac85786ac039ecd1f70476c5bc7e9946e3da9f59080652294256e95",
    "withdraw/gio_signals.py": "d665dd19b6fd211fedaf26cc33b7c43217b6d4e48904669d71524f95c1972765",
    "withdraw/issuer.py": "37a290bd65d8d41e22552d4f36ba0e7d47f99489b2155e32a02d206af8eea4d4",
    "withdraw/owner.py": "be666c7263f776fc7b4532a81634b64dcfb9f2641fb3be7dbae92fcc94505063",
    "withdraw/projection.py": "e875e918c5ee187291973005a8b942b85f17612ec5a014cb49788826579d5597",
    "withdraw/revoke_adapter.py": "62317a54aca87e5149f099e81c721d219340e5af3d6e1f80df29a3e54e74f799",
    "withdraw/session_stopped.py": "a3a6e684aea4f6dfde03ef0b46c866097700103023f12ac4e557d73ceb9b4096",
    "withdraw/session_units.py": "e407456f30464cd8eaf7ee57752adbd11d26e20d05d85be33c7dde12ae338240",
    "withdraw/source_set.py": "75b39dda35e4d0fbc3a94d130c5be484d65cb85b090a80ea63c4ab5771aedf4b",
    "withdraw/unit_measurement.py": "9c736b300a3399f53a092448a04f4f7eb5ab90c84b135a27463334ff63eb6afe",
}
EXERCISE_STEPS = ("policy", "labelled", "mounted", "enabled", "api", "session", "snap", "stopped", "disabled", "rebooted")
EXERCISE_PACKAGES = {
    "python3-gobject-base-3.58.0-6.fc45.x86_64.rpm":
        "6c7f55708b60803f327a33ab16359f6437c5106f69d572e8639fcb5eae9a8602",
    "systemd-container-262-3.fc45.x86_64.rpm":
        "d2e6a43bdb0d1e14b5664bc91af3315a6df089410266f8e46edc761bd69d7450",
}


def exercise_complete(serial):
    markers = [line for line in serial.splitlines() if b"SNAPDLAB_CHECK" in line]
    return markers == [f"SNAPDLAB_CHECK {step}".encode() for step in EXERCISE_STEPS]


def stage_exercise(stage):
    for relative, expected in EXERCISE_PINS.items():
        source = LAB / relative
        if any(parent.is_symlink() for parent in source.parents if LAB in parent.parents):
            raise RuntimeError("symlink in exercise inputs")
        target = stage / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        pinned_copy(source, target, expected)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--approve-boot", action="store_true", required=True)
    parser.add_argument("--guest-sha256", required=True)
    parser.add_argument("--repomd-sha256", required=True)
    parser.add_argument("--exercise", action="store_true")
    parser.add_argument("--inputs-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    for value in (args.guest_sha256, args.repomd_sha256):
        if not re.fullmatch(r"[0-9a-f]{64}", value):
            raise RuntimeError("pins must be lowercase SHA-256 values")
    if args.guest_sha256 != EXPORT_HASH:
        raise RuntimeError("guest export hash mismatch")
    inputs = args.inputs_dir
    if (not inputs.is_absolute() or inputs.is_symlink() or not inputs.is_dir()
            or "," in str(inputs) or any(ord(char) < 32 for char in str(inputs))):
        raise RuntimeError("absolute media directory required")
    parent = args.output.parent
    info = parent.lstat()
    if (not args.output.is_absolute() or not stat.S_ISDIR(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid()
            or os.path.lexists(args.output) or "," in str(parent)
            or any(ord(char) < 32 for char in str(parent))):
        raise RuntimeError("private, empty output path required")
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise RuntimeError("KVM unavailable")
    with tempfile.TemporaryDirectory(prefix=".launch-", dir=parent) as tmp:
        work = Path(tmp)
        env = dict(ENV, TMPDIR=tmp)
        verifier = ROOT / "verify-inputs.sh"
        if verifier.is_symlink() or not verifier.is_file() or digest(verifier) != VERIFIER_SHA256:
            raise RuntimeError("verifier hash mismatch or link")
        subprocess.run(verifier_sandbox_command(inputs),
                       cwd=ROOT, env=env, check=True, stdout=subprocess.DEVNULL)
        stage = work / "data"
        rpms = stage / "rpms"
        rpms.mkdir(parents=True)
        source_rpms = inputs / "rpms-fedora"
        manifest = {}
        for line in (ROOT / "rpm-manifest.sha256").read_text().splitlines():
            match = re.fullmatch(r"([0-9a-f]{64})  rpms-fedora/([^/]+\.rpm)", line)
            if not match or match[2] in manifest:
                raise RuntimeError("invalid RPM manifest")
            manifest[match[2]] = match[1]
        files = list(source_rpms.iterdir())
        if len(manifest) != 178 or {p.name for p in files} != set(manifest):
            raise RuntimeError("RPM set mismatch")
        for source in files:
            target = rpms / source.name
            copy_regular(source, target)
            if digest(target) != manifest[source.name]:
                raise RuntimeError(f"RPM hash mismatch: {source.name}")
        for directory, files, name in ((PREP, PREP_FILES, "prep"),
                                       (PRODUCER, PRODUCER_FILES, "producer"),
                                       (LAB / "collector", COLLECTOR_FILES, "collector")):
            if directory.is_symlink() or not directory.is_dir():
                raise RuntimeError("invalid media source directory")
            target = stage / name
            target.mkdir()
            for filename, expected in files.items():
                pinned_copy(directory / filename, target / filename, expected)
        pinned_copy(PREP / "guest_export.py", stage / "prep/guest_export.py", EXPORT_HASH)
        if args.exercise:
            stage_exercise(stage)
            for name, checksum in EXERCISE_PACKAGES.items():
                pinned_copy(inputs / "extra" / name, stage / name, checksum)
        pinned_copy(inputs / "fedora.gpg", stage / "fedora45.asc", KEY_HASH)
        pinned_copy(ROOT / "rpm-manifest.sha256", stage / "rpm-manifest.sha256", MANIFEST_HASH)
        repodata = inputs / "rpm-repodata"
        if repodata.is_symlink() or not repodata.is_dir():
            raise RuntimeError("rpm-repodata directory required")
        dest_repodata = rpms / "repodata"
        dest_repodata.mkdir()
        pinned_copy(repodata / "repomd.xml", dest_repodata / "repomd.xml", args.repomd_sha256)
        tree = ET.parse(dest_repodata / "repomd.xml")
        namespace = {"r": "http://linux.duke.edu/metadata/repo"}
        seen = {"repomd.xml"}
        for item in tree.findall("./r:data", namespace):
            location = item.find("r:location", namespace)
            checksum = item.find("r:checksum", namespace)
            if location is None or checksum is None or checksum.get("type") != "sha256":
                raise RuntimeError("unsupported repository metadata")
            href = location.get("href", "")
            if not re.fullmatch(r"repodata/[A-Za-z0-9._+-]+", href):
                raise RuntimeError("invalid repository metadata path")
            name = href.removeprefix("repodata/")
            value = checksum.text or ""
            if name in seen or not re.fullmatch(r"[0-9a-f]{64}", value):
                raise RuntimeError("invalid repository metadata checksum")
            seen.add(name)
            pinned_copy(repodata / name, dest_repodata / name, value)
        if len(seen) == 1 or {p.name for p in repodata.iterdir()} != seen:
            raise RuntimeError("repository metadata set mismatch")
        image = work / "inputs.ext4"
        size = sum(p.stat().st_size for p in stage.rglob("*") if p.is_file())
        with image.open("xb") as f:
            f.truncate(max(64 * 1024 * 1024, size * 2 + 32 * 1024 * 1024))
        subprocess.run(["/usr/sbin/mke2fs", "-q", "-t", "ext4", "-F", "-L", "SNAPDLAB",
                        "-d", str(stage), str(image)], env=env, check=True)
        cidata = work / "cidata.img"
        builder = work / "make-cidata.py"
        pinned_copy(ROOT / "make-cidata.py", builder, CIDATA_SHA256)
        subprocess.run(["/usr/bin/python3", "-I", "-B", str(builder), str(cidata)],
                       env=env, check=True)
        serial_path = work / "serial"
        frame_path = work / "frame"
        socket_path = work / "request.sock"
        cmd = qemu_command(image, cidata, socket_path, reboot=args.exercise, inputs=inputs)
        launcher_exit = 1
        capture_complete = False
        qemu_status = marker_status = receiver_status = "unknown"
        capture_status = "unknown"
        try:
            code = run_transport(cmd, env, socket_path, frame_path, serial_path)
            capture_complete = True
            capture_status = "complete"
            qemu_status = "zero" if code == 0 else "nonzero"
            if code == 0:
                serial = serial_path.read_bytes()
                markers = [line.removesuffix(b"\r") for line in serial.splitlines()
                           if b"SNAPDLAB_BASE_" in line]
                marker_status = outcome_marker_bytes(serial)
                if args.exercise:
                    for step in EXERCISE_STEPS:
                        if f"SNAPDLAB_CHECK {step}".encode() in serial.splitlines():
                            print(f"exercise: {step}", flush=True)
                if markers == [b"SNAPDLAB_BASE_EXIT=0"] and (
                    not args.exercise or exercise_complete(serial)
                ):
                    launcher_exit = 0
        except (OSError, RuntimeError, subprocess.SubprocessError):
            launcher_exit = 1
            if not capture_complete:
                capture_status = "failed"
        emit_diagnostic(serial_path, capture_complete)
        try:
            with trusted_host() as accept:
                try:
                    accept(frame_path, serial_path, launcher_exit, stage, args.output)
                    receiver_status = "accepted"
                except (OSError, ValueError):
                    receiver_status = "rejected"
                    raise RuntimeError("host rejected request") from None
        finally:
            emit_outcome(qemu_status, marker_status, capture_status, receiver_status)
        if launcher_exit:
            raise RuntimeError("guest or QEMU failed")
        print("PASS; request accepted")


if __name__ == "__main__":
    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError, ET.ParseError) as error:
        print(f"preflight failed: {error}", file=sys.stderr)
        sys.exit(1)
