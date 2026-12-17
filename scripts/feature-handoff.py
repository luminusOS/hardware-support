import hashlib
import importlib.util
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "luminusOS/system-extensions"
REPOSITORY_ID = "1474434141"
WORKFLOW = ".github/workflows/feature-handoff.yml"
REF = "refs/heads/main"
RECIPES = {"snapd": ROOT / "extensions/snapd"}
BUNDLE_LIMIT = 4 << 20


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


packer = load(ROOT / "scripts/local-feature-candidate.py")
relay = load(ROOT / "extensions/nvidia-open/bin/relay-upload.py")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def identities(env):
    expected = {
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REPOSITORY_ID": REPOSITORY_ID,
        "GITHUB_REF": REF,
        "GITHUB_WORKFLOW_REF": f"{REPOSITORY}/{WORKFLOW}@{REF}",
        "GITHUB_WORKFLOW_SHA": env["GITHUB_SHA"],
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "RUNNER_ENVIRONMENT": "github-hosted",
    }
    if any(env.get(key) != value for key, value in expected.items()):
        raise ValueError("unexpected workflow context")
    for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"):
        if not re.fullmatch(r"[1-9][0-9]{0,18}", env[key]) or int(env[key]) >= 2**63:
            raise ValueError("invalid run identity")
    producer = {
        "repository": REPOSITORY,
        "workflow": WORKFLOW,
        "commit": env["GITHUB_SHA"],
        "run_id": int(env["GITHUB_RUN_ID"]),
        "attempt": int(env["GITHUB_RUN_ATTEMPT"]),
    }
    packer.identity.validate_identity(producer, packer.identity.PRODUCER)
    target = packer.identity.load_identity(env["TARGET_JSON"])
    packer.identity.validate_identity(target, packer.identity.TARGET)
    if (
        canonical(target).decode() != env["TARGET_JSON"]
        or target["architecture"] != "x86_64"
        or not target["kernel"].endswith(".x86_64")
        or ".." in target["kernel"]
    ):
        raise ValueError("expected canonical Workstation target")
    feature = env["FEATURE_ID"]
    if feature not in RECIPES:
        raise ValueError("unapproved recipe")
    return feature, producer, target


def docker(*args, capture=False):
    result = subprocess.run(
        ["docker", *args],
        cwd=ROOT,
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if capture:
        return result.stdout.strip()


def run_recipe(directory, target, work):
    uid, gid = os.getuid(), os.getgid()
    if not uid or not gid:
        raise ValueError("expected a non-root runner")
    tag = "feature-build-" + secrets.token_hex(16)
    output = work / "output"
    output.mkdir(mode=0o700)
    docker(
        "build",
        "--platform=linux/amd64",
        "--tag",
        tag,
        "--file",
        str(directory / "Containerfile"),
        ".",
    )
    try:
        container = docker(
            "create",
            "--pull=never",
            "--platform=linux/amd64",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=256",
            "--memory=3g",
            "--user",
            f"{uid}:{gid}",
            "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=1g",
            "--volume",
            f"{output}:/output:rw",
            tag,
            canonical(target).decode(),
            capture=True,
        )
        if not re.fullmatch(r"[0-9a-f]{64}", container):
            raise ValueError("invalid build container")
        try:
            docker("start", container)
            if docker("wait", container, capture=True) != "0":
                raise ValueError("recipe failed")
        finally:
            if docker("rm", "--force", container, capture=True) != container:
                raise ValueError("unconfirmed build container removal")
        if docker("ps", "-aq", "--no-trunc", "--filter", f"id={container}", capture=True):
            raise ValueError("build container still present")
    finally:
        docker("image", "rm", tag)
    return output / "payload"


def declaration(feature, producer, target, archive, nonce):
    return (
        canonical(
            {
                "version": 1,
                "nonce": nonce,
                "feature": feature,
                "producer": producer,
                "target": target,
                "archive": {"size": len(archive), "sha256": hashlib.sha256(archive).hexdigest()},
            }
        )
        + b"\n"
    )


def candidate(root):
    return packer.read_bounded(root / "candidate.tar", packer.TOTAL_LIMIT + (1 << 20))


def build(root, env):
    feature, producer, target = identities(env)
    directory = RECIPES[feature]
    recipe = packer.read_recipe(directory / "recipe.json")
    if recipe["feature_id"] != feature:
        raise ValueError("recipe identity mismatch")
    root.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir=root) as work:
        payload = run_recipe(directory, target, Path(work))
        directory_fd = packer.open_directory(payload)
        try:
            if sorted(os.listdir(directory_fd)) != list(recipe["files"]):
                raise ValueError("unexpected recipe outputs")
        finally:
            os.close(directory_fd)
        files = packer.read_payloads(recipe, {name: payload / name for name in recipe["files"]})
        packer.create(root / "candidate.tar", recipe, producer, target, files)
    raw = declaration(feature, producer, target, candidate(root), secrets.token_hex(32))
    if len(raw) > packer.identity.DOCUMENT_LIMIT:
        raise ValueError("oversized declaration")
    (root / "declaration.json").write_bytes(raw)
    with open(env["GITHUB_OUTPUT"], "a", encoding="ascii") as outputs:
        print("digest=sha256:" + hashlib.sha256(raw).hexdigest(), file=outputs)


def envelope(root, env):
    feature, producer, target = identities(env)
    raw = packer.read_bounded(root / "declaration.json", packer.identity.DOCUMENT_LIMIT)
    if env["DECLARATION_DIGEST"] != "sha256:" + hashlib.sha256(raw).hexdigest():
        raise ValueError("declaration changed")
    nonce = packer.identity.load_identity(raw.decode("ascii"))["nonce"]
    archive = candidate(root)
    if not re.fullmatch(r"[0-9a-f]{64}", nonce) or raw != declaration(
        feature, producer, target, archive, nonce
    ):
        raise ValueError("candidate changed")
    bundle = packer.read_bounded(env["BUNDLE"], BUNDLE_LIMIT)
    if type(json.loads(bundle)) is not dict:
        raise ValueError("invalid attestation bundle")
    path = root / "envelope.tar"
    with tarfile.open(path, "x", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in (
            ("declaration.json", raw),
            ("bundle.json", bundle),
            ("candidate.tar", archive),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o600
            tar.addfile(info, io.BytesIO(data))
    return path


def upload(root, env):
    if env["DRY_RUN"] != "false":
        raise ValueError("private upload requires explicit opt-in")
    path = envelope(root, env)
    prefix = (
        f"private-envelopes/v1/{REPOSITORY_ID}/{env['GITHUB_RUN_ID']}/{env['GITHUB_RUN_ATTEMPT']}"
    )
    relay.upload(
        path,
        env["FEATURE_RELAY_URL"],
        relay.GithubTokenProvider(env["FEATURE_RELAY_AUDIENCE"]),
        expected_prefix=prefix,
    )


def main():
    os.umask(0o077)
    if len(sys.argv) != 2:
        raise SystemExit("expected build, upload or cleanup")
    root = Path(os.environ["RUNNER_TEMP"]) / "feature-handoff"
    if sys.argv[1:] == ["cleanup"]:
        if root.exists():
            shutil.rmtree(root)
        return
    operation = {"build": build, "upload": upload}[sys.argv[1]]
    operation(root, os.environ)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        raise SystemExit(f"recipe container {error.cmd[1]} failed") from None
    except (KeyError, OSError, ValueError, TypeError, RecursionError, relay.UploadError):
        raise SystemExit(f"feature handoff {sys.argv[1]} failed") from None
