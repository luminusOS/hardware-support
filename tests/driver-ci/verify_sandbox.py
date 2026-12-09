import argparse
import json
import os
import re
import subprocess
import tempfile
import uuid
from pathlib import Path
from unittest.mock import Mock

from sandbox_handoff import collect, confirm_teardown

HOSTED_IMAGE = (
    "registry.fedoraproject.org/fedora@"
    "sha256:9a25fbd290b867469a9da1ba235b81a41fdde57e007532efb25c34ccde0442ed"
)
CACHED_IMAGE = "sha256:2ebd1b6dd1ae3ed5c60a30e597d2833fd9c6c7c3370a403c2326693b5d8be41a"
FIXTURE_ENV = {
    "ACTIONS_ID_TOKEN_REQUEST_URL": "https://oidc.invalid/synthetic",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic-not-a-token",
    "GITHUB_ENV": "env",
    "GITHUB_OUTPUT": "output",
    "GITHUB_PATH": "path",
    "GITHUB_STATE": "state",
    "GITHUB_STEP_SUMMARY": "summary",
}


def verify_mounts(engine, identity, incoming, outgoing):
    (record,) = json.loads(engine("container", "inspect", identity))
    actual = {
        (mount["Type"], mount["Source"], mount["Destination"], mount["RW"])
        for mount in record["Mounts"]
    }
    expected = {
        ("bind", str(incoming), "/fixture-input", False),
        ("bind", str(outgoing), "/fixture-output", True),
    }
    if len(record["Mounts"]) != 2 or actual != expected:
        raise ValueError("unexpected sandbox bind mounts")
    if record["HostConfig"]["NetworkMode"] != "none":
        raise ValueError("unexpected sandbox network mode")


def verify(root, cached_podman):
    uid, gid = os.getuid(), os.getgid()
    if uid == 0 or gid == 0:
        raise ValueError("run the proof as an unprivileged user")
    runtime = "podman" if cached_podman else "docker"
    image = CACHED_IMAGE if cached_podman else HOSTED_IMAGE
    local_flags = ["--userns=keep-id", "--read-only-tmpfs=false"] if cached_podman else []
    label = ",Z" if cached_podman else ""
    incoming, outgoing = root / "in", root / "out"
    incoming.mkdir()
    outgoing.mkdir()
    fixture = Path(__file__).with_name("sandbox_fixture.sh")
    canaries = {
        incoming / fixture.name: fixture.read_bytes(),
        incoming / "canary": b"synthetic-input\n",
        root / "host-canary": b"synthetic-host\n",
    }
    for key, file in FIXTURE_ENV.items():
        if key.startswith("GITHUB_"):
            canaries[root / file] = b"synthetic-runner-command\n"
    for path, value in canaries.items():
        path.write_bytes(value)
    cli_env = os.environ | {
        key: str(root / value) if key.startswith("GITHUB_") else value
        for key, value in FIXTURE_ENV.items()
    }

    def engine(*args, env=None):
        return subprocess.run(
            [runtime, *args], env=env, check=True, text=True,
            stdout=subprocess.PIPE, timeout=30,
        ).stdout.strip()

    name = "synthetic-driver-" + uuid.uuid4().hex
    removed = False
    try:
        identity = engine(
            "create", "--name", name, "--pull=never", "--user", f"{uid}:{gid}",
            "--network=none", "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--pids-limit=64",
            "--entrypoint=/usr/bin/bash", *local_flags,
            "--volume", f"{incoming}:/fixture-input:ro{label}",
            "--volume", f"{outgoing}:/fixture-output:rw{label}",
            image, "/fixture-input/sandbox_fixture.sh", str(uid), str(gid),
            *FIXTURE_ENV, env=cli_env,
        )
        if re.fullmatch(r"[0-9a-f]{64}", identity) is None:
            raise ValueError("sandbox identity not confirmed")
        verify_mounts(engine, identity, incoming, outgoing)
        engine("start", "--attach", identity)

        def confirm():
            nonlocal removed
            confirm_teardown(engine, identity)
            removed = True
            if any(path.read_bytes() != value for path, value in canaries.items()):
                raise ValueError("synthetic host canary changed")

        upload = Mock()
        collect(outgoing, confirm, upload)
        upload.assert_called_once_with(b"synthetic-sandbox-result\n")
    finally:
        if not removed:
            existing = engine("ps", "-aq", "--filter", f"name=^{name}$")
            if existing:
                engine("rm", "--force", name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run the inert sandbox fixture")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--cached-podman", action="store_true")
    modes.add_argument("--pull-hosted", action="store_true")
    args = parser.parse_args()
    if args.pull_hosted:
        subprocess.run(
            ["docker", "pull", "--platform=linux/amd64", HOSTED_IMAGE],
            check=True,
            timeout=90,
        )
    with tempfile.TemporaryDirectory(prefix="synthetic-driver-") as directory:
        verify(Path(directory).resolve(), args.cached_podman)
    print("Synthetic sandbox, teardown, and single mock upload verified")
