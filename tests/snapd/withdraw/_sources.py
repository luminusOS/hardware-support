from __future__ import annotations

import hashlib
import importlib.abc
import importlib.util
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parent
_AUTHENTICATED: dict[str, tuple[ModuleType, str | None]] = {}


class _VerifiedSourceLoader(importlib.abc.SourceLoader):
    def __init__(self, path: str, data: bytes) -> None:
        self._path = path
        self._data = data

    def get_filename(self, fullname: str) -> str:
        return self._path

    def get_data(self, path: str) -> bytes:
        return self._data


def load(name: str, relative: str, sha256: str | None = None) -> ModuleType:
    if name in sys.modules:
        entry = _AUTHENTICATED.get(name)
        if entry is None or entry[0] is not sys.modules[name] or entry[1] != sha256:
            raise ImportError(f"{name} was not loaded and authenticated by this loader")
        return entry[0]
    path = ROOT / relative
    data = path.read_bytes()
    if sha256 is not None and hashlib.sha256(data).hexdigest() != sha256:
        raise ImportError(f"{path} does not match the pinned SHA-256")
    loader = _VerifiedSourceLoader(str(path), data)
    spec = importlib.util.spec_from_loader(name, loader, origin=str(path))
    if spec is None:
        raise ImportError(f"Cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        loader.exec_module(module)
    except BaseException:
        del sys.modules[name]
        raise
    _AUTHENTICATED[name] = (module, sha256)
    return module
