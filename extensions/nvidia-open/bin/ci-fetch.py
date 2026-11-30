#!/usr/bin/env python3

import hashlib
import importlib.util
import json
import os
import sys
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
MANIFEST = HERE.parent / "manifests/nvidia-620.70.06.json"
ALLOWED_HOSTS = {"download.nvidia.com", "codeload.github.com", "kojipkgs.fedoraproject.org"}
KERNEL = "7.3.6-300.fc45.x86_64"
SOURCE_URL = "https://codeload.github.com/NVIDIA/open-gpu-kernel-modules/tar.gz/refs/tags/620.70.06"
SOURCE_SHA256 = "bc9fa156dcdc5e0ed19c3c9ea70cfe2b8c9a0fdc415426af1ba5c3a1f9a7238d"
SOURCE_LIMIT = 256 << 20
KERNEL_DEVEL_LIMIT = 128 << 20
KERNEL_DEVEL_URL = (
    "https://kojipkgs.fedoraproject.org/packages/kernel/7.3.6/300.fc45"
    f"/data/signed/f577861e/x86_64/kernel-devel-{KERNEL}.rpm"
)


def kernel_pins() -> dict[str, str]:
    spec = importlib.util.spec_from_file_location("kernel_pin", HERE / "kernel-pin.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.PINS


def plan() -> dict[str, dict[str, object]]:
    manifest = json.loads(MANIFEST.read_text())
    vendor = manifest["vendor_archive"]
    version = manifest["driver_version"]
    return {
        "run": {
            "url": vendor["url"],
            "sha256": vendor["sha256"],
            "size": vendor["size_bytes"],
            "name": f"NVIDIA-Linux-x86_64-{version}.run",
        },
        "source": {
            "url": SOURCE_URL,
            "sha256": SOURCE_SHA256,
            "size": None,
            "limit": SOURCE_LIMIT,
            "name": f"open-gpu-kernel-modules-{version}.tar.gz",
        },
        "kernel-devel": {
            "url": KERNEL_DEVEL_URL,
            "sha256": kernel_pins()[KERNEL],
            "size": None,
            "limit": KERNEL_DEVEL_LIMIT,
            "name": f"kernel-devel-{KERNEL}.rpm",
        },
    }


def check_url(url: str) -> None:
    parts = urlsplit(url)
    if (parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS or parts.username
            or parts.password or parts.port or parts.fragment):
        raise ValueError("input URL is not an allowed https source")


class PinnedSourceRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url, dest, sha256, size, *, limit=None, opener=None):
    check_url(url)
    if opener is None:
        opener = urllib.request.build_opener(PinnedSourceRedirect()).open
    dest = Path(dest)
    cap = size if size is not None else limit
    digest = hashlib.sha256()
    received = 0
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    complete = False
    try:
        with os.fdopen(fd, "wb") as out, opener(url, timeout=60) as response:
            if response.geturl() != url:
                try:
                    check_url(response.geturl())
                except ValueError as error:
                    raise ValueError("redirect left the allowed https sources") from error
            while chunk := response.read(1 << 20):
                received += len(chunk)
                if received > cap:
                    raise ValueError("input exceeds its pinned size limit")
                digest.update(chunk)
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        if size is not None and received != size:
            raise ValueError("input size does not match its pin")
        if digest.hexdigest() != sha256:
            raise ValueError("input SHA-256 mismatch")
        complete = True
    finally:
        if not complete:
            dest.unlink(missing_ok=True)


def main() -> None:
    if sys.argv[1:] == ["--kernel"]:
        print(KERNEL)
        return
    if len(sys.argv) != 2:
        print("usage: ci-fetch.py DEST_DIRECTORY | --kernel", file=sys.stderr)
        sys.exit(2)
    try:
        pinned = plan()
        directory = Path(sys.argv[1])
        for item in pinned.values():
            download(item["url"], directory / item["name"], item["sha256"], item["size"],
                     limit=item.get("limit"))
    except (OSError, ValueError) as error:
        print(f"ci-fetch: {error}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
