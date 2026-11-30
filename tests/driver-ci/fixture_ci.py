import hashlib
import io
import json
import py_compile
import runpy
import tarfile
from pathlib import Path

PACKER = (
    Path(__file__).resolve().parents[2]
    / "extensions/nvidia-open/bin/pack-local-candidate.py"
)
add_bytes = runpy.run_path(str(PACKER))["add_bytes"]
MEMBERS = ("identity.json", "fixture_driver.pyc")
SOURCE_SHA256 = "fe9adc8fba0ff2c40f03e6202cda78c8c883eaf8ba8d2b84a51c3ea84bb7404e"


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def archive_claim(archive):
    return {"sha256": hashlib.sha256(archive).hexdigest(), "size": len(archive)}


def fixture_identity(target):
    return {
        "driver": "synthetic-ci-fixture",
        "upstream": "fixture://driver-ci",
        "upstream_version": "1.0.0",
        "package_revision": 1,
        "source_sha256": SOURCE_SHA256,
        "target": target,
    }


def fixture_receipt(identity, attempt, claim):
    run, number = attempt
    return encode(
        {"identity": identity, "run": run, "attempt": number, "archive": claim}
    )


def pack_fixture(identity_bytes, driver_bytes):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in zip(MEMBERS, (identity_bytes, driver_bytes), strict=True):
            add_bytes(archive, name, data)
    return buffer.getvalue()


def build_fixture(source, directory, identity):
    if hashlib.sha256(source.read_bytes()).hexdigest() != identity["source_sha256"]:
        raise ValueError("fixture source SHA-256 does not match its pin")
    compiled = directory / MEMBERS[1]
    py_compile.compile(
        str(source),
        cfile=str(compiled),
        dfile=source.name,
        doraise=True,
        optimize=0,
        invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH,
    )
    output = directory / "fixture.tar"
    with output.open("xb") as stream:
        stream.write(pack_fixture(encode(identity), compiled.read_bytes()))
    return output


def check_fixture_archive(data, identity):
    if len(data) != tarfile.RECORDSIZE:
        raise ValueError("fixture USTAR must occupy exactly one record")
    block = tarfile.BLOCKSIZE
    offset = 0
    payloads = []
    for name in MEMBERS:
        try:
            header = tarfile.TarInfo.frombuf(
                data[offset : offset + block], "utf-8", "strict"
            )
        except (tarfile.HeaderError, UnicodeError) as error:
            raise ValueError(f"invalid fixture USTAR header: {name}") from error
        offset += block
        if (
            header.name != name
            or header.type != tarfile.REGTYPE
            or not 0 < header.size <= len(data) - offset
        ):
            raise ValueError(f"invalid fixture USTAR member: {name}")
        payloads.append(data[offset : offset + header.size])
        offset += ((header.size + block - 1) // block) * block
    embedded, driver = payloads
    if embedded != encode(identity):
        raise ValueError("fixture embedded identity mismatch")
    if data != pack_fixture(embedded, driver):
        raise ValueError(
            "fixture USTAR has noncanonical headers, padding, or extra members"
        )


class LocalInsertOnly:
    def __init__(self):
        self.entries = {}

    def insert(self, key, data):
        if self.entries.setdefault(key, data) != data:
            raise ValueError(f"insert-only conflict: {key}")

    def read(self, key):
        return self.entries[key]


def admit_fixture(
    identity, attempt, expected_claim, archive, receipt, objects, catalog
):
    if receipt != fixture_receipt(identity, attempt, expected_claim):
        raise ValueError(
            "fixture receipt mismatch: identity or attempt, SHA-256 and size"
        )
    if archive_claim(archive) != expected_claim:
        raise ValueError("fixture archive does not match expected SHA-256 or size")
    check_fixture_archive(archive, identity)

    scope = hashlib.sha256(encode(identity)).hexdigest()
    incoming = {
        (scope, *attempt, "fixture.tar"): archive,
        (scope, *attempt, "receipt.json"): receipt,
    }
    for key, data in incoming.items():
        objects.insert(key, data)
    for key, data in incoming.items():
        if objects.read(key) != data:
            raise ValueError(f"fixture readback mismatch: {key[-1]}")
    catalog.insert(
        ("catalog", scope), encode({"identity": identity, "archive": expected_claim})
    )
