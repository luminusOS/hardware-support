from __future__ import annotations

import re
import uuid

_HEX = re.compile(r"[0-9a-f]{32}\Z")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")


def normalize_attempt(value: str | uuid.UUID) -> str:
    if isinstance(value, uuid.UUID):
        result = value.hex
    elif type(value) is str:
        if _HEX.fullmatch(value):
            result = value
        elif _UUID.fullmatch(value):
            result = uuid.UUID(value).hex
        else:
            raise ValueError("attempt must be lowercase hex or a canonical UUID")
    else:
        raise ValueError("attempt must be lowercase hex or a canonical UUID")
    if result == "0" * 32:
        raise ValueError("attempt must be nonzero")
    return result


def unit_name(attempt: str | uuid.UUID) -> str:
    return f"luminusos-snapd-stop@{normalize_attempt(attempt)}.service"
