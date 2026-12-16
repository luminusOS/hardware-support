"""Derive the laboratory extension compatibility from a target os-release."""

import re
import shlex

_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*\Z")


def extension_release(path):
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, raw = line.partition("=")
        if not separator or not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise ValueError("invalid os-release entry")
        if key in values:
            raise ValueError(f"duplicate os-release key: {key}")
        try:
            parsed = shlex.split(raw, comments=False)
        except ValueError as exc:
            raise ValueError("invalid os-release value") from exc
        if len(parsed) != 1:
            raise ValueError("invalid os-release value")
        values[key] = parsed[0]

    if values.get("ID") != "fedora" or values.get("VERSION_ID") != "45":
        raise ValueError("expected Fedora 45 base")
    level = values.get("SYSEXT_LEVEL")
    compatibility_key, compatibility_value = (
        ("SYSEXT_LEVEL", level) if level else ("VERSION_ID", values["VERSION_ID"])
    )
    if not _VALUE.fullmatch(compatibility_value):
        raise ValueError("invalid extension compatibility value")
    return f"ID=fedora\n{compatibility_key}={compatibility_value}\n"
