"""Validate the untrusted dispatch inputs before using them."""

import importlib.util
import re
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


assembler = load("assemble-local-candidate")
notices = load("source-and-notices")


def validate_target(raw):
    target = assembler.load_identity(raw)
    assembler.validate_identity(target, assembler.TARGET)
    if target["architecture"] != "x86_64" or not target["kernel"].endswith(".x86_64"):
        raise ValueError("unsupported architecture")
    return target


def validate_kernel_url(url):
    try:
        parsed = urlsplit(url)
        if (
            parsed.scheme != "https"
            or parsed.netloc != "kojipkgs.fedoraproject.org"
            or parsed.query
            or parsed.fragment
            or parsed.port is not None
            or not re.fullmatch(
                r"/packages/kernel/(?:[A-Za-z0-9_+~-][A-Za-z0-9._+~-]*/)+"
                r"[A-Za-z0-9_+~-][A-Za-z0-9._+~-]*\.rpm",
                parsed.path,
                re.ASCII,
            )
            or any(part in (".", "..") for part in parsed.path.split("/"))
        ):
            raise ValueError
    except ValueError:
        raise ValueError("invalid kernel-devel URL") from None
    return url


def validate_pins(raw):
    return notices.load_pins_json(raw)


def producer(env):
    workflow = ".github/workflows/nvidia-open-handoff.yml"
    if (
        env["GITHUB_WORKFLOW_REF"]
        != f"luminusOS/system-extensions/{workflow}@refs/heads/main"
    ):
        raise ValueError("unexpected workflow context")
    result = {
        "repository": env["GITHUB_REPOSITORY"],
        "commit": env["GITHUB_SHA"],
        "workflow": workflow,
        "run_id": int(env["GITHUB_RUN_ID"]),
        "attempt": int(env["GITHUB_RUN_ATTEMPT"]),
    }
    assembler.validate_identity(result, assembler.PRODUCER)
    if result["repository"] != "luminusOS/system-extensions":
        raise ValueError("unexpected repository")
    return result
