import hashlib
import importlib.util
import json
import tarfile
from pathlib import Path

BIN = Path(__file__).resolve().parents[1] / "bin"


def load(name: str):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_").removesuffix(".py"), BIN / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


assemble = load("assemble-local-candidate.py")
packer = load("pack-local-candidate.py")


def check_candidate(archive, producer, target):
    path = Path(archive)
    info = path.stat()
    if not path.is_file() or path.is_symlink() or not 0 < info.st_size <= packer.ARCHIVE_LIMIT:
        raise ValueError("candidate archive must be a bounded regular file")
    archive_digest = hashlib.sha256()
    with path.open("rb") as stream:
        def read_exact(size):
            data = stream.read(size)
            if len(data) != size:
                raise ValueError("candidate archive is truncated")
            archive_digest.update(data)
            return data

        claims = {}
        for name in packer.ENTRIES:
            header = read_exact(tarfile.BLOCKSIZE)
            member = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
            canonical = tarfile.TarInfo(name)
            canonical.mode = 0o600
            canonical.size = member.size
            limit = packer.DOCUMENT_LIMIT if name == "candidate.json" else packer.FILE_LIMIT
            if not 0 < member.size <= limit or header != canonical.tobuf(tarfile.USTAR_FORMAT):
                raise ValueError(f"candidate archive has a noncanonical header: {name}")
            if name == "candidate.json":
                manifest = read_exact(member.size)
                document = json.loads(manifest, object_pairs_hook=assemble.unique_object)
                if (type(document) is not dict or set(document) != {"schema", "producer", "target", "files"}
                        or type(document["schema"]) is not int or document["schema"] != 1):
                    raise ValueError("invalid candidate manifest shape")
                assemble.validate_identity(document["producer"], assemble.PRODUCER)
                assemble.validate_identity(document["target"], assemble.TARGET)
                if document["producer"] != producer or document["target"] != target:
                    raise ValueError("candidate identity does not match the expected run and target")
                claims = document["files"]
                if type(claims) is not dict or set(claims) != set(packer.FILES):
                    raise ValueError("candidate manifest file set is wrong")
            else:
                remaining = member.size
                digest = hashlib.sha256()
                while remaining:
                    chunk = read_exact(min(remaining, 1 << 20))
                    digest.update(chunk)
                    remaining -= len(chunk)
                claim = claims[name]
                if (type(claim) is not dict or type(claim.get("size")) is not int
                        or claim != {"size": member.size, "sha256": digest.hexdigest()}):
                    raise ValueError(f"candidate member does not match manifest claim: {name}")
            if any(read_exact(-member.size % tarfile.BLOCKSIZE)):
                raise ValueError("candidate archive has noncanonical member padding")
        end = 2 * tarfile.BLOCKSIZE
        end += -(stream.tell() + end) % tarfile.RECORDSIZE
        trailer = read_exact(end)
        if any(trailer[:tarfile.BLOCKSIZE]):
            try:
                extra = tarfile.TarInfo.frombuf(trailer[:tarfile.BLOCKSIZE], "utf-8", "strict")
            except (tarfile.HeaderError, UnicodeError) as error:
                raise ValueError("candidate archive has a noncanonical ending") from error
            raise ValueError(f"unexpected extra member: {extra.name}")
        if any(trailer) or stream.tell() != info.st_size or stream.read(1):
            raise ValueError("candidate archive has a noncanonical ending")
    return {
        "sha256": archive_digest.hexdigest(),
        "size": info.st_size,
        "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
    }
