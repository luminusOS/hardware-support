import json
import os
import pwd
import shutil
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

import backend
import lab_request as lab

STACK = lab.MEDIA / "withdraw"
PUBLIC = Path("/run/extensions")
PRIVATE = Path("/run/luminusos-snapd-lab")
ALLOW = PRIVATE / "allowed"
WORK = backend.WORK
SYSUPDATE = "/usr/lib/systemd/systemd-sysupdate"
SOCKETS = ("/run/snapd.socket", "/run/snapd-snap.socket")
TRANSFER = Path("/var/lib/luminusos/snapd-lab/luminusos-snapd_2.77.1.raw")
BOOT = Path("/proc/sys/kernel/random/boot_id")
PREVIOUS = Path("/var/lib/luminusos/snapd-lab-boot")
KEEP = Path("/var/snap/luminus-test/common/preserved")
USER = "fedora"
SNAPS = ("luminus-test", "luminus-test-base", "snapd")
GI_RPM = "python3-gobject-base-3.58.0-6.fc45.x86_64.rpm"


def run(*args):
    result = subprocess.run(args, env=backend.ENV, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=120, check=True)
    return result.stdout.decode().strip()


def require(value, reason):
    if not value:
        raise ValueError(reason)


def enforcing():
    require(run("getenforce") == "Enforcing", "SELinux mode changed")


def as_user(*args):
    runtime = f"/run/user/{pwd.getpwnam(USER).pw_uid}"
    return run("runuser", "-u", USER, "--", "env", f"XDG_RUNTIME_DIR={runtime}",
               f"DBUS_SESSION_BUS_ADDRESS=unix:path={runtime}/bus", *args)


def user(*args):
    return as_user("systemctl", "--user", *args)


def prepare_catalog(source):
    TRANSFER.parent.mkdir(parents=True)
    catalog = TRANSFER.parent.parent / "catalog"
    catalog.mkdir()
    shutil.copyfile(source, catalog / TRANSFER.name)
    config = Path("/etc/sysupdate.d/80-snapd-lab.transfer")
    config.write_text(f"""[Transfer]
Features=snapd
Verify=yes

[Source]
Type=regular-file
Path={catalog}
MatchPattern=luminusos-snapd_@v.raw

[Target]
Type=regular-file
Path=/var/lib/luminusos/snapd-lab
MatchPattern=luminusos-snapd_@v.raw
InstancesMax=2
""")
    run("restorecon", "-RF", "/etc/sysupdate.d", TRANSFER.parent.parent)


def feature_enabled():
    data = json.loads(run(SYSUPDATE, "--offline", "--json=short", "features", "snapd"))
    require(data.get("id") == "snapd" and type(data.get("enabled")) is bool, "unknown feature")
    return data["enabled"]


def configure():
    PRIVATE.mkdir(mode=0o700)
    PUBLIC.mkdir(parents=True, exist_ok=True)
    require(not any(PUBLIC.iterdir()), "unexpected extension")
    for src in (lab.MEDIA / "units").rglob("*"):
        if src.is_file():
            rel = src.relative_to(lab.MEDIA / "units")
            dest = Path("/etc" if rel.parts[0] == "sysupdate.d" else "/run") / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("xb") as target:
                target.write(src.read_bytes())
    for name in ("system/snapd.socket", "user/snapd.session-agent.socket"):
        folder = Path("/run/systemd") / (name + ".d")
        folder.mkdir(exist_ok=True, parents=True)
        with (folder / "91-luminusos-cleanup.conf").open("x") as dropin:
            dropin.write("[Socket]\nRemoveOnStop=yes\n")
    run("restorecon", "-RF", "/run/systemd/system", "/run/systemd/user", "/etc/sysupdate.d")
    run("systemctl", "daemon-reload")


def build(io, payload):
    producer = ("python3", "-I", "-B", io.producer)
    policy = WORK / "snappy.pp.bz2"
    run(*producer, "export-policy", "--fedora-key", io.key, "--rpm", io.rpms[-1],
        "--output", policy)
    require(lab.digest(policy) == lab.POLICY_HASH, "unexpected policy")
    run("semodule", "-X", "200", "-i", policy)
    enforcing()
    require(run("matchpathcon", "-N", "-n", "/usr/libexec/snapd/snapd").split(":")[2]
            == "snappy_exec_t", "wrong daemon label")
    step("policy")
    request = WORK / "request.json"
    labels = WORK / "labels.json"
    with request.open("xb") as out:
        out.write(payload)
    run("python3", "-I", "-B", lab.MEDIA / "collector/cli.py", "measure",
        "--request", request, "--output", labels)
    output = WORK / "build"
    result = json.loads(run(
        *producer, "build", "--fedora-key", io.key,
        *(arg for rpm in io.rpms for arg in ("--rpm", rpm)),
        "--os-release", io.release.resolve(), "--expect-request", request,
        "--selinux-labels", labels, "--output-dir", output,
    ))
    step("labelled")
    return output / "luminusos-snapd.raw", result["image"]


def merge(source, metadata, run_id, boot):
    import owner
    import projection

    version = "2.77.1"
    with source.open("rb") as stream, projection.project(
        PUBLIC, stream, metadata["size"], metadata["sha256"], enabled=True,
    ) as identity:
        expected = owner.Expectation(run_id, boot, version, identity.device, identity.inode,
                                     metadata["size"], metadata["sha256"])
        context = (run_id, boot, version)
        owner.pin(PUBLIC, PRIVATE, identity, expected, context)
        fd = projection._directory(PUBLIC)
        try:
            projection._lock_sources(fd)
            projection.require_published(PUBLIC, identity)
            run("systemd-sysext", "refresh")
        finally:
            os.close(fd)
    run("systemctl", "daemon-reload")
    for path in ("/usr/bin/snap", "/usr/libexec/snapd/snapd", "/usr/libexec/snapd/snap-confine"):
        run("matchpathcon", "-V", path)
    return expected, context


def start():
    for directory in (
        "cache", "snaps", "snap/bin", "assertions", "dbus-1/services", "dbus-1/system-services",
        "seccomp/bpf", "desktop/applications", "cookie", "device", "hostfs", "inhibit",
        "lib/gl", "lib/gl32", "lib/glvnd", "lib/vulkan", "mount", "cgroup",
    ):
        (Path("/var/lib/snapd") / directory).mkdir(parents=True, exist_ok=True)
    for path in ("/var/lib/snapd", "/var/cache/snapd", "/var/snap", "/tmp/snap-private-tmp"):
        Path(path).mkdir(mode=0o700 if path.startswith("/tmp/") else 0o755, exist_ok=True)
        run("restorecon", "-RF", path)
    ALLOW.touch(mode=0o600, exist_ok=False)
    run("systemctl", "start", "snapd.socket")


def probe_api():
    info = json.loads(run("curl", "-fsS", "--max-time", "60", "--unix-socket",
                          SOCKETS[0], "http://localhost/v2/system-info"))
    require(info["status-code"] == 200 and info["result"]["version"].startswith("2.77.1"),
            "unexpected API response")
    require("snapd" in run("snap", "version"), "snap client missing")
    pid = int(run("systemctl", "show", "--value", "-p", "MainPID", "snapd.service"))
    require(pid > 1 and Path(f"/proc/{pid}/attr/current").read_text().split(":")[2] == "snappy_t",
            "wrong daemon domain")
    enforcing()
    step("api")
    run("systemd-run", "--unit=snapd-lab-session", "--uid", USER, "--property=PAMName=login",
        "/usr/bin/sleep", "300")
    for _ in range(100):
        if Path(f"/run/user/{pwd.getpwnam(USER).pw_uid}/bus").is_socket():
            break
        time.sleep(0.1)
    user("daemon-reload")
    user("start", "snapd.session-agent.socket")
    require(user("is-active", "snapd.session-agent.socket") == "active", "session socket missing")
    user("start", "snapd.session-agent.service")
    require(user("is-active", "snapd.session-agent.service") == "active", "agent not running")
    step("session")


def smoke():
    system = WORK / "lab-system"
    base = WORK / "lab-base"
    app = WORK / "lab-app"
    for name, root, meta in (
        ("snapd", system, "type: snapd\n"),
        ("luminus-test-base", base, "type: base\n"),
        ("luminus-test", app, "base: luminus-test-base\napps:\n  luminus-test:\n    command: bin/echo test-snap-ok\n"),
    ):
        (root / "meta").mkdir(parents=True)
        (root / "meta/snap.yaml").write_text(
            f"name: {name}\nversion: '2.77.1'\nsummary: Offline test\ndescription: Local check\n"
            "architectures: [amd64]\ngrade: stable\nconfinement: strict\n" + meta)
    for directory in (
        "dev", "etc", "home", "media", "mnt", "proc", "root", "run", "snap", "sys", "tmp",
        "usr/bin", "usr/lib/snapd", "usr/libexec/snapd", "usr/lib64", "usr/share", "usr/src",
        "usr/lib/modules", "usr/lib/firmware", "var/log", "var/snap", "var/tmp", "var/lib/snapd",
        "var/lib/extrausers", "var/lib/jenkins",
    ):
        (base / directory).mkdir(parents=True, exist_ok=True)
    for name in ("lib", "lib64", "bin"):
        (base / name).symlink_to("usr/" + name)
    (app / "bin").mkdir()
    shutil.copy("/usr/bin/echo", app / "bin/echo")
    for directory in ("lib", "libexec"):
        shutil.copy("/usr/libexec/snapd/snap-exec", base / f"usr/{directory}/snapd/snap-exec")
    for name in ("ld-linux-x86-64.so.2", "libc.so.6"):
        shutil.copy("/usr/lib64/" + name, base / "usr/lib64" / name)
    shutil.copytree("/usr/libexec/snapd", system / "usr/lib/snapd", symlinks=True)
    (system / "usr/bin").mkdir()
    for name in ("snap", "snapctl"):
        shutil.copy("/usr/bin/" + name, system / "usr/bin" / name)
    run("snap", "set", "system", "store.access=offline")

    for folder in (system, base, app):
        image = WORK / (folder.name + ".snap")
        run("mksquashfs", folder, image, "-noappend", "-all-root", "-comp", "xz")
        run("snap", "install", "--dangerous", image)
    output = as_user("snap", "run", "luminus-test")
    require(output == "test-snap-ok", "snap did not run")
    as_user("bash", "-c", 'set -Ceu; mkdir -p "$HOME/snap/luminus-test/common"; '
            'printf "%s\\n" "$1" > "$HOME/snap/luminus-test/common/preserved"', "snap-data", output)
    enforcing()
    KEEP.parent.mkdir(parents=True, exist_ok=True)
    with KEEP.open("x") as data:
        data.write("luminus-snap-data\n")


def processes(uid):
    found = []
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            exe = (proc / "exe").readlink()
            if proc.stat().st_uid == uid and (str(exe).startswith("/usr/libexec/snapd/")
                                              or str(exe) == "/usr/bin/snap"):
                found.append(proc.name)
        except (FileNotFoundError, ProcessLookupError):
            continue
    return found


def residue(paths):
    return tuple(item for item in paths if os.path.lexists(item))


def withdraw(expected, context):
    import collector
    import coordinator
    import revoke_adapter
    import session_stopped
    from gi.repository import Gio, GLib
    from session_units import SYSTEM_UNITS, USER_UNITS

    record = pwd.getpwnam(USER)
    uid = record.pw_uid
    run_id, boot, _version = context
    attempt = uuid.uuid4().hex
    account = collector.Identity(uuid.uuid5(uuid.UUID(boot), USER).hex, uid, record.pw_gid,
                                 record.pw_dir)
    runtime = Path(f"/run/user/{uid}")

    class Probe:
        def session(self):
            sid = run("loginctl", "show-user", USER, "--value", "-p", "Sessions").split()
            sid = [item for item in sid if run("loginctl", "show-session", item, "--value",
                                              "-p", "Class") in ("user", "background")]
            require(len(sid) == 1, "expected one session")
            actual_uid = run("loginctl", "show-session", sid[0], "--value", "-p", "User")
            return sid[0], int(actual_uid), USER

        def pair(self):
            return tuple(user("show", "--value", "-p", "ActiveState", unit) for unit in USER_UNITS)

    probe = Probe()
    flags = Gio.DBusConnectionFlags
    local, remote = socket.socketpair()
    bridge = subprocess.Popen(
        ["systemd-stdio-bridge", "--user"], user=uid, group=record.pw_gid, extra_groups=(),
        env={**backend.ENV, "XDG_RUNTIME_DIR": str(runtime),
             "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus"},
        stdin=remote, stdout=remote,
    )
    remote.close()
    conn = None
    try:
        stream = Gio.Socket.new_from_fd(local.detach()).connection_factory_create_connection()
        conn = Gio.DBusConnection.new_sync(
            stream, None, flags.AUTHENTICATION_CLIENT | flags.MESSAGE_BUS_CONNECTION, None, None,
        )

        def manager():
            return conn.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus",
                                  "org.freedesktop.DBus", "GetNameOwner",
                                  GLib.Variant("(s)", ("org.freedesktop.systemd1",)),
                                  GLib.VariantType.new("(s)"), Gio.DBusCallFlags.NONE,
                                  5000, None).unpack()[0]

        exp = coordinator.AttemptExpectation.create(
            run_id=run_id, boot=boot, session=probe.session(), manager=manager(),
            attempt=attempt, deadline=GLib.get_monotonic_time() + 90_000_000,
        )
        stop = coordinator.SessionStopCoordinator(conn, exp, probe, Gio=Gio, GLib=GLib)

        def current():
            require(not ALLOW.exists() and manager() == exp.manager and probe.session() == exp.session,
                    "stop context changed")
            return revoke_adapter.Context(run_id, Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                                          account, attempt, stop.result.invocation.hex())

        def system():
            units = {unit: run("systemctl", "show", "--value", "-p", "ActiveState", unit)
                     for unit in SYSTEM_UNITS}
            return revoke_adapter.SystemSample(current(), units, processes(0), residue(SOCKETS))

        def session():
            state = {"uid": uid, "session": run("loginctl", "show-session", exp.session[0],
                                               "--value", "-p", "State"),
                     "manager": run("systemctl", "is-active", f"user@{uid}.service"),
                     "units": dict(zip(USER_UNITS, probe.pair(), strict=True))}
            row = stop.result.events[-1]
            task = session_stopped.Task(row["load"], row["active"], row["result"],
                                        row["invocation"].hex())
            observed = (manager().encode(), uid, runtime.stat().st_ino, exp.session[0].encode())
            return session_stopped.Sample(account, boot, state, observed, processes(uid), task,
                                          residue((runtime / "snapd-session-agent.socket",)))

        def refresh():
            unmount_snaps()
            run("systemd-sysext", "refresh")
            run("systemctl", "daemon-reload")
            user("daemon-reload")
            return not any(os.path.lexists(path) for path in ("/usr/bin/snap",
                           "/usr/libexec/snapd/snapd", *SOCKETS, runtime / "snapd-session-agent.socket"))

        def revoke():
            ALLOW.unlink()
            require(not feature_enabled(), "feature enabled during revocation")

        root = os.open("/", os.O_DIRECTORY | os.O_RDONLY)
        try:
            result = stop.withdraw(
                PUBLIC, PRIVATE, expected, context, root_fd=root, account=account,
                read_context=current, read_system=system, read_session=session,
                revoke_authorization=revoke, stop_system=lambda: run("systemctl", "stop", *SYSTEM_UNITS),
                refresh=refresh,
            )
        finally:
            os.close(root)
        step("stopped")
        recovery = PUBLIC / result.recovery_name
        require(lab.digest(recovery) == expected.digest, "recovery changed")
        recovery.unlink()
    finally:
        if conn is not None and not conn.is_closed():
            conn.close_sync(None)
        if bridge.poll() is None:
            bridge.terminate()
        bridge.wait(timeout=5)


def unmount_snaps():
    for name in SNAPS:
        tree = Path("/var/lib/snapd/snap") / name
        mounted = (tree / "current").resolve(strict=True)
        require(mounted.parent == tree and mounted.name == "x1" and mounted.is_mount(),
                "unexpected snap mount")
        unit = run("systemd-escape", "--path", "--suffix=mount", mounted)
        run("systemctl", "disable", "--now", unit)
        require(not mounted.is_mount(), "snap mount retained")


def wait_for(condition, timeout, process=None):
    limit = time.monotonic() + timeout
    while not condition():
        require(time.monotonic() < limit, "timed out waiting for state")
        require(process is None or process.poll() is None, "watcher exited early")
        time.sleep(0.25)


def remove_policy():
    run("semodule", "-X", "200", "-r", "snappy")
    enforcing()
    require("snappy" not in run("semodule", "-l").split(), "policy remains")


def watch(metadata):
    backend.Backend().check_environment()
    sys.path.insert(0, str(STACK))
    wait_for(lambda: TRANSFER.is_file() and feature_enabled(), 120)
    policy = WORK / "snappy.pp.bz2"
    require(lab.digest(policy) == lab.POLICY_HASH, "policy changed")
    require(lab.digest(TRANSFER) == metadata["sha256"], "transfer mismatch")
    run("semodule", "-X", "200", "-i", policy)
    enforcing()
    expected, context = merge(TRANSFER, metadata, uuid.uuid4().hex, BOOT.read_text().strip())
    step("mounted")
    require(feature_enabled(), "feature revoked during activation")
    start()
    step("enabled")
    wait_for(lambda: not feature_enabled(), 300)
    withdraw(expected, context)
    remove_policy()
    run("restorecon", "-RF", "/var/lib/snapd", "/var/cache/snapd", "/var/snap",
        Path(pwd.getpwnam(USER).pw_dir) / "snap")
    require(not any(PUBLIC.iterdir()) and not ALLOW.exists(), "projection remains")
    step("disabled")


def step(name):
    line = f"SNAPDLAB_CHECK {name}\n".encode("ascii")
    if os.write(3, line) != len(line):
        raise OSError("short exercise marker")


def arm_recheck():
    with PREVIOUS.open("x") as target:
        target.write(BOOT.read_text())
    unit = Path("/etc/systemd/system/luminusos-snapd-recheck.service")
    with unit.open("x") as target:
        target.write("""[Unit]
After=multi-user.target cloud-final.service
ConditionPathExists=/var/lib/luminusos/snapd-lab-boot

[Service]
Type=oneshot
ExecStart=/usr/bin/bash /var/lib/snapd_lab-wrapper.sh recheck

[Install]
WantedBy=cloud-final.service
""")
    run("restorecon", "-F", unit, PREVIOUS)
    run("systemctl", "enable", unit.name)


def check_disabled():
    enforcing()
    require(not feature_enabled(), "feature still enabled")
    require("snappy" not in run("semodule", "-l").split(), "policy still present")
    uid = pwd.getpwnam(USER).pw_uid
    require(not processes(0) and not processes(uid), "running processes")
    require(not residue((ALLOW, PUBLIC / "luminusos-snapd.raw", "/usr/bin/snap",
                         "/usr/libexec/snapd/snapd", "/usr/libexec/snapd/snap-confine",
                         *SOCKETS, f"/run/user/{uid}/snapd-session-agent.socket")), "socket or sysext remains")
    require(KEEP.read_text() == "luminus-snap-data\n", "system data lost")
    saved = Path(pwd.getpwnam(USER).pw_dir) / "snap/luminus-test/common/preserved"
    require(as_user("cat", saved) == "test-snap-ok", "user data lost")
    for name in SNAPS:
        require(not (Path("/var/lib/snapd/snap") / name / "x1").is_mount(), "snap remounted")
        require((Path("/var/lib/snapd/snaps") / f"{name}_x1.snap").is_file(), "snap data lost")


def recheck():
    backend.Backend().check_environment()
    require(uuid.UUID(PREVIOUS.read_text().strip()) != uuid.UUID(BOOT.read_text().strip()),
            "boot did not change")
    check_disabled()
    step("rebooted")


def exercise(io, payload):
    io.base.check_environment()
    run("rpm", "-i", lab.MEDIA / GI_RPM, lab.MEDIA / "systemd-container-262-3.fc45.x86_64.rpm")
    configure()
    source, metadata = build(io, payload)
    remove_policy()
    prepare_catalog(source)
    require(not feature_enabled(), "feature enabled at baseline")
    with subprocess.Popen(
        ["python3", "-B", __file__, "--watch", str(metadata["size"]), metadata["sha256"]],
        env=backend.ENV, stdin=subprocess.DEVNULL, pass_fds=(3,),
    ) as worker:
        try:
            run("updatectl", "enable", "--now", "snapd")
            wait_for(lambda: Path(SOCKETS[0]).is_socket(), 120, worker)
            probe_api()
            smoke()
            step("snap")
            run("updatectl", "disable", "--now", "snapd")
            require(worker.wait(timeout=150) == 0, "withdrawal failed")
        finally:
            if worker.poll() is None:
                worker.terminate()
    check_disabled()
    arm_recheck()


if __name__ == "__main__":
    if sys.argv[1:] == ["--recheck"]:
        recheck()
    elif len(sys.argv) == 4 and sys.argv[1] == "--watch":
        watch({"size": int(sys.argv[2]), "sha256": sys.argv[3]})
    else:
        sys.exit(2)
