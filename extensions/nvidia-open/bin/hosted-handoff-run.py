import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
RELAY = "https://luminusos-hardware-relay-staging.leandromqrs.workers.dev"
AUDIENCE = "luminusos-hardware-relay-staging"
FEDORA = "registry.fedoraproject.org/fedora@sha256:9a25fbd290b867469a9da1ba235b81a41fdde57e007532efb25c34ccde0442ed"
DOCKERFILE = f"""FROM {FEDORA}
RUN dnf -y --setopt=install_weak_deps=False install gcc gcc-c++ make binutils rpm cpio kmod tar gzip bc flex bison perl-interpreter elfutils-libelf-devel openssl-devel diffutils findutils python3 dwarves gnupg2 && dnf clean all
"""


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


try:
    diagnostics = load("handoff-diagnostics")
except Exception:  # noqa: BLE001
    print("hosted handoff failed", file=sys.stderr)
    raise SystemExit(1) from None
StageFailure = diagnostics.StageFailure


def check_redirect(original, new):
    first, second = urlsplit(original), urlsplit(new)
    if (first.scheme, first.netloc) != (second.scheme, second.netloc):
        raise ValueError("cross-origin redirect")


class SameOriginRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_redirect(req.full_url, newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def docker_command(scratch, recipe, image, uid, gid):
    return [
        "docker", "run", "--rm", "--platform", "linux/amd64", "--network", "none",
        "--log-driver", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,mode=1777",
        "--env", "HOME=/tmp", "--env", "PYTHONDONTWRITEBYTECODE=1",
        "--user", f"{uid}:{gid}", "--cidfile", f"{scratch}/container-id",
        "--mount", f"type=bind,src={recipe},dst=/recipe,readonly",
        "--mount", f"type=bind,src={scratch}/inputs,dst=/inputs,readonly",
        "--mount", f"type=bind,src={scratch}/work,dst=/work",
        image, "python3", "/recipe/bin/hosted-handoff-container.py",
    ]


def public_summary(result, dry_run, identity):
    required = {"archive_sha256", "archive_size"}
    if not dry_run:
        required |= {"archive_key", "receipt_key"}
    if type(result) is not dict or set(result) != required:
        raise ValueError("invalid result fields")
    if (type(result["archive_size"]) is not int or not 0 < result["archive_size"] <= 512 << 20
            or result["archive_size"] % 10240
            or not isinstance(result["archive_sha256"], str)
            or re.fullmatch("[0-9a-f]{64}", result["archive_sha256"]) is None
            or set(identity) != {"run_id", "run_attempt", "sha"}
            or any(type(identity[name]) is not int or not 0 < identity[name] < 2**63
                   for name in ("run_id", "run_attempt"))
            or not isinstance(identity["sha"], str)
            or re.fullmatch("[0-9a-f]{40}", identity["sha"]) is None):
        raise ValueError("invalid public result")
    if not dry_run:
        prefix = f"candidates/1474434141/{identity['run_id']}/{identity['run_attempt']}/"
        if (result["archive_key"] != prefix + "candidate.tar"
                or result["receipt_key"] != prefix + "receipt.json"):
            raise ValueError("invalid relay keys")
    return result | {"dry_run": dry_run} | identity


def paths():
    run_id, attempt = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"]
    if not all(re.fullmatch(r"[1-9][0-9]{0,18}", value) for value in (run_id, attempt)):
        raise ValueError("invalid run identity")
    scratch = Path(os.environ["RUNNER_TEMP"]) / f"nvidia-handoff-{run_id}-{attempt}"
    return scratch, f"nvidia-handoff:{run_id}-{attempt}"


def run_quiet(command, *, stage=None, nested=False, **kwargs):
    try:
        result = subprocess.run(command, check=True, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE if nested else subprocess.DEVNULL, **kwargs)
    except subprocess.CalledProcessError as error:
        if stage is None:
            raise
        failure = diagnostics.parse(error.stderr) if nested else None
        raise failure or StageFailure(stage, error.returncode) from None
    if result.returncode:
        if stage is None:
            raise subprocess.CalledProcessError(result.returncode, command)
        failure = diagnostics.parse(result.stderr) if nested else None
        raise failure or StageFailure(stage, result.returncode)
    return result.stdout


def prepare(scratch):
    helper = load("hosted-handoff-inputs")
    fetch = load("ci-fetch")
    target = helper.validate_target(os.environ["TARGET_JSON"])
    url = helper.validate_kernel_url(os.environ["KERNEL_DEVEL_URL"])
    pins = helper.validate_pins(os.environ["NOTICE_PINS_JSON"])
    producer = helper.producer(os.environ)
    canonical = lambda value: json.dumps(value, sort_keys=True, separators=(",", ":"))
    scratch.mkdir(mode=0o700)
    inputs, work = scratch / "inputs", scratch / "work"
    inputs.mkdir(mode=0o700)
    work.mkdir(mode=0o700)
    (work / "out").mkdir(mode=0o700)
    config = {"target": canonical(target), "pins": canonical(pins), "producer": canonical(producer)}
    (work / "config.json").write_text(canonical(config))
    opener = urllib.request.build_opener(SameOriginRedirect()).open
    items = fetch.plan()
    for key, name in (("run", "vendor.run"), ("source", "source.tar.gz")):
        item = items[key]
        fetch.download(item["url"], inputs / name, item["sha256"], item["size"],
                       limit=item.get("limit"), opener=opener)
    fetch.download(url, inputs / "kernel-devel.rpm", target["kernel_devel_sha256"], None,
                   limit=fetch.KERNEL_DEVEL_LIMIT, opener=opener)


def build(scratch, image):
    run_quiet(["docker", "build", "--platform", "linux/amd64", "--tag", image, "-"],
              input=DOCKERFILE.encode(), stage="docker_build")
    run_quiet(docker_command(str(scratch), str(HERE.parent), image, os.getuid(), os.getgid()),
              stage="docker_run", nested=True)


def publish(scratch):
    archive = scratch / "work/out/candidate.tar"
    fd = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        before = os.fstat(file.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or stat.S_IMODE(before.st_mode) != 0o600):
            raise ValueError("invalid candidate archive")
        digest = hashlib.file_digest(file, "sha256").hexdigest()
        after = os.fstat(file.fileno())
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("candidate archive changed")
        size = before.st_size
    dry_run = os.environ["DRY_RUN"] == "true"
    if os.environ["DRY_RUN"] not in ("true", "false"):
        raise ValueError("invalid dry-run value")
    result = {"archive_sha256": digest, "archive_size": size}
    if not dry_run:
        output = run_quiet([sys.executable, str(HERE / "relay-upload.py"), str(archive),
                            "--relay-url", RELAY, "--audience", AUDIENCE])
        result = json.loads(output)
        if result.get("archive_sha256") != digest or result.get("archive_size") != size:
            raise ValueError("relay receipt mismatch")
    identity = {"run_id": int(os.environ["GITHUB_RUN_ID"]),
                "run_attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
                "sha": os.environ["GITHUB_SHA"]}
    summary = public_summary(result, dry_run, identity)
    lines = [f"{key}={str(value).lower() if isinstance(value, bool) else value}"
             for key, value in summary.items()]
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        output.write("\n".join(lines) + "\n")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as output:
        output.write("\n".join(f"- {line}" for line in lines) + "\n")


def image_exists(image):
    result = subprocess.run(["docker", "image", "inspect", image], capture_output=True, check=False)
    if result.returncode == 0:
        return True
    missing = (f"Error: No such image: {image}", f"Error response from daemon: No such image: {image}")
    if result.returncode == 1 and result.stderr.decode("utf-8", "replace").strip() in missing:
        return False
    raise ValueError("could not inspect Docker image")


def cleanup(scratch, image):
    cid = scratch / "container-id"
    if cid.is_file() and not cid.is_symlink():
        value = cid.read_text().strip()
        if not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ValueError("container identity invalid; private scratch remains")
        subprocess.run(["docker", "rm", "-f", value], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)
        remaining = subprocess.run(["docker", "container", "ls", "--all", "--quiet",
                                    "--no-trunc", "--filter", f"id={value}"],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)
        if remaining.stdout.strip():
            raise ValueError("container remains; private scratch remains")
    try:
        if image_exists(image):
            removed = subprocess.run(["docker", "image", "rm", "-f", image],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            if removed.returncode != 0:
                raise ValueError("Docker image removal failed")
            if image_exists(image):
                raise ValueError("Docker image remains")
    finally:
        if scratch.is_symlink():
            raise ValueError("scratch is a symlink")
        if scratch.exists():
            shutil.rmtree(scratch)
        if scratch.exists() or scratch.is_symlink():
            raise ValueError("scratch cleanup failed")


def main():
    os.umask(0o077)
    scratch, image = paths()
    action = sys.argv[1]
    if action == "prepare":
        prepare(scratch)
    elif action == "build":
        build(scratch, image)
    elif action == "publish":
        publish(scratch)
    elif action == "cleanup":
        cleanup(scratch, image)
    else:
        raise ValueError("invalid action")


def entrypoint():
    try:
        main()
    except StageFailure as error:
        print(f"hosted handoff failed: {error}", file=sys.stderr)
        return 1
    except Exception:  # noqa: BLE001
        if len(sys.argv) > 1 and sys.argv[1] == "cleanup":
            print("cleanup failed; private scratch, container, or image may remain", file=sys.stderr)
        else:
            print("hosted handoff failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(entrypoint())
