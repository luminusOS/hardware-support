import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fixture_ci import (
    LocalInsertOnly,
    add_bytes,
    admit_fixture,
    archive_claim,
    build_fixture,
    encode,
    fixture_identity,
    fixture_receipt,
)

DRIVER = Path(__file__).with_name("fixture_driver.py")
TARGET = {
    "image_digest": "sha256:" + "1" * 64,
    "kernel_release": "0.0.0-ci-fixture",
    "arch": "x86_64",
    "kernel_devel": {"name": "kernel-devel-ci-fixture", "sha256": "2" * 64},
}
CURRENT = ("fixture-run", 2)
BUILD = """
import json
import sys
from pathlib import Path
from fixture_ci import build_fixture

source = Path(sys.argv[1])
build_fixture(source, source.parent, json.loads(sys.argv[2]))
"""


def pack_members(members):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as packed:
        for name, data in members:
            if isinstance(name, tarfile.TarInfo):
                packed.addfile(name)
            else:
                add_bytes(packed, name, data)
    return buffer.getvalue()


def member_bytes(data, member):
    return data[member.offset_data : member.offset_data + member.size]


def driver_member(data):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as packed:
        member = packed.getmember("fixture_driver.pyc")
        return member.name, member_bytes(data, member)


class FixtureCITests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.identity = fixture_identity(TARGET)

    def build(self, label, mtime, identity=None, *, source_bytes=None, hash_seed=None):
        directory = self.root / label
        directory.mkdir()
        source = directory / DRIVER.name
        payload = DRIVER.read_bytes() if source_bytes is None else source_bytes
        source.write_bytes(payload)
        os.utime(source, (mtime, mtime))
        identity = self.identity if identity is None else identity
        if hash_seed is None:
            return build_fixture(source, directory, identity).read_bytes()
        subprocess.run(
            [sys.executable, "-B", "-c", BUILD, str(source), json.dumps(identity)],
            cwd=DRIVER.parent,
            env=os.environ | {"PYTHONHASHSEED": str(hash_seed)},
            check=True,
            timeout=15,
        )
        return (directory / "fixture.tar").read_bytes()

    def test_two_independent_builds_pack_identically(self):
        first = self.build("first", 1_700_000_000, hash_seed=1)
        second = self.build("second", 1_800_000_000, hash_seed=99)
        first_sha, second_sha = (archive_claim(a)["sha256"] for a in (first, second))
        self.assertEqual(first_sha, second_sha)
        self.assertEqual(first, second)
        with tarfile.open(fileobj=io.BytesIO(first)) as archive:
            self.assertEqual(
                archive.getnames(), ["identity.json", "fixture_driver.pyc"]
            )
            manifest = archive.getmember("identity.json")
            self.assertEqual(json.loads(member_bytes(first, manifest)), self.identity)
            self.assertGreater(archive.getmember("fixture_driver.pyc").size, 16)

    def test_build_refuses_source_bytes_outside_the_pin(self):
        source = b"def probe(): pass\n"
        with self.assertRaisesRegex(ValueError, "source SHA-256"):
            self.build("wrong-source", 1_700_000_000, source_bytes=source)
        files = {p.name for p in (self.root / "wrong-source").iterdir()}
        self.assertEqual(files, {DRIVER.name})

    def handoff(self):
        candidate = self.build("candidate", 1_700_000_000)
        reference = self.build("reference", 1_800_000_000)
        return candidate, archive_claim(reference), LocalInsertOnly(), LocalInsertOnly()

    def admit(self, archive, receipt, claim, objects, catalog, *, attempt=CURRENT):
        admit_fixture(self.identity, attempt, claim, archive, receipt, objects, catalog)

    def test_wrong_identity_or_prior_attempt_leaves_stores_empty(self):
        archive, expected, objects, catalog = self.handoff()
        for field, wrong in [
            ("driver", "another-fixture"),
            ("upstream", "fixture://another-upstream"),
            ("upstream_version", "2.0.0"),
            ("package_revision", 2),
            ("source_sha256", "5" * 64),
            ("image_digest", "sha256:" + "3" * 64),
            ("kernel_release", "0.0.1-ci-fixture"),
            ("arch", "aarch64"),
            ("kernel_devel", TARGET["kernel_devel"] | {"sha256": "4" * 64}),
            ("run", ("another-fixture-run", 2)),
            ("attempt", ("fixture-run", 1)),
        ]:
            with self.subTest(field=field):
                target = TARGET | {field: wrong} if field in TARGET else TARGET
                identity = fixture_identity(target)
                if field not in TARGET and field not in {"run", "attempt"}:
                    identity[field] = wrong
                attempt = wrong if field in {"run", "attempt"} else CURRENT
                receipt = fixture_receipt(identity, attempt, archive_claim(archive))
                with self.assertRaisesRegex(ValueError, "receipt.*identity or attempt"):
                    self.admit(archive, receipt, expected, objects, catalog)
                self.assertEqual(objects.entries, {})
                self.assertEqual(catalog.entries, {})

    def assert_archive_refused(self, artifact, reference, explanation):
        expected = archive_claim(reference)
        self.assertEqual(archive_claim(artifact), expected)
        receipt = fixture_receipt(self.identity, CURRENT, expected)
        objects, catalog = LocalInsertOnly(), LocalInsertOnly()
        with self.assertRaisesRegex(ValueError, explanation):
            self.admit(artifact, receipt, expected, objects, catalog)
        self.assertEqual(objects.entries, {})
        self.assertEqual(catalog.entries, {})

    def test_coherent_wrong_embedded_identity_is_refused(self):
        alternate = b'def probe():\n    return "alternate fixture"\n'
        for field, wrong in [
            ("driver", "other-fixture"),
            ("upstream", "fixture://other-driver"),
            ("upstream_version", "2.0.0"),
            ("package_revision", 2),
            ("source_sha256", hashlib.sha256(alternate).hexdigest()),
            ("image_digest", "sha256:" + "3" * 64),
            ("kernel_release", "0.0.1-ci-fixture"),
            ("arch", "aarch64"),
            ("kernel_devel", TARGET["kernel_devel"] | {"sha256": "4" * 64}),
            ("attempt", 1),
        ]:
            with self.subTest(field=field):
                identity = self.identity | {field: wrong}
                if field in TARGET:
                    identity = self.identity | {"target": TARGET | {field: wrong}}
                source = alternate if field == "source_sha256" else None
                artifact, reference = (
                    self.build(
                        f"{label}-{field}",
                        mtime,
                        identity,
                        source_bytes=source,
                        hash_seed=seed,
                    )
                    for label, mtime, seed in (
                        ("artifact", 1_700_000_000, 1),
                        ("reference", 1_800_000_000, 99),
                    )
                )
                self.assert_archive_refused(
                    artifact, reference, "embedded identity mismatch"
                )

    def test_invalid_ustar_identity_or_members_are_refused(self):
        archive, _, _, _ = self.handoff()
        manifest = ("identity.json", encode(self.identity))
        driver = driver_member(archive)
        symlink = tarfile.TarInfo(driver[0])
        symlink.type = tarfile.SYMTYPE
        symlink.linkname = "other-file"
        tampered = ("identity.json", b"{}")
        noncanonical = ("identity.json", manifest[1] + b"\n")
        for members, explanation in [
            ([tampered, driver], "embedded identity mismatch"),
            ([noncanonical, driver], "embedded identity mismatch"),
            ([manifest, driver, manifest], "USTAR"),
            ([driver], "USTAR"),
            ([manifest, ("../" + driver[0], driver[1])], "USTAR"),
            ([manifest, (symlink, b"")], "USTAR"),
        ]:
            with self.subTest(members=[str(name) for name, _ in members]):
                self.assert_archive_refused(
                    pack_members(members), pack_members(members), explanation
                )

    def test_changed_bytes_and_forged_claims_are_refused_before_writes(self):
        archive, expected, objects, catalog = self.handoff()
        receipt = fixture_receipt(self.identity, CURRENT, expected)
        wrong_target = fixture_identity(TARGET | {"arch": "aarch64"})
        repacked = self.build("wrong-target", 1_700_000_000, wrong_target)
        for label, adulterated in [
            ("same length", b"X" + archive[1:]),
            ("truncated", archive[:-1]),
            ("repacked for another arch", repacked),
        ]:
            with self.subTest(label=label):
                with self.assertRaisesRegex(ValueError, "archive.*SHA-256 or size"):
                    self.admit(adulterated, receipt, expected, objects, catalog)
                forged = fixture_receipt(
                    self.identity, CURRENT, archive_claim(adulterated)
                )
                with self.assertRaisesRegex(ValueError, "receipt.*SHA-256 and size"):
                    self.admit(adulterated, forged, expected, objects, catalog)
                self.assertEqual(objects.entries, {})
                self.assertEqual(catalog.entries, {})

    def test_catalog_is_not_written_until_both_objects_read_back_exactly(self):
        archive, expected, _, _ = self.handoff()
        receipt = fixture_receipt(self.identity, CURRENT, expected)
        for bad_name in ("fixture.tar", "receipt.json"):
            with self.subTest(object=bad_name):
                objects, catalog = LocalInsertOnly(), LocalInsertOnly()

                def read_corrupted(
                    key, bad_name=bad_name, objects=objects, catalog=catalog
                ):
                    self.assertEqual(catalog.entries, {})
                    if key[-1] == bad_name:
                        return b"damaged readback"
                    return objects.entries[key]

                with (
                    patch.object(objects, "read", side_effect=read_corrupted),
                    self.assertRaisesRegex(
                        ValueError, f"readback mismatch: {bad_name}"
                    ),
                ):
                    self.admit(archive, receipt, expected, objects, catalog)
                self.assertCountEqual(objects.entries.values(), [archive, receipt])
                self.assertEqual(catalog.entries, {})

    def test_exact_replays_are_idempotent_and_conflicts_never_replace(self):
        archive, expected, objects, catalog = self.handoff()
        receipt = fixture_receipt(self.identity, CURRENT, expected)
        self.admit(archive, receipt, expected, objects, catalog)
        accepted_objects = objects.entries.copy()
        accepted_catalog = catalog.entries.copy()
        self.assertCountEqual(accepted_objects.values(), [archive, receipt])
        self.assertEqual(
            [json.loads(value) for value in accepted_catalog.values()],
            [{"identity": self.identity, "archive": expected}],
        )

        self.admit(archive, receipt, expected, objects, catalog)
        self.assertEqual(objects.entries, accepted_objects)
        self.assertEqual(catalog.entries, accepted_catalog)

        next_attempt = ("fixture-run", 3)
        replay_receipt = fixture_receipt(self.identity, next_attempt, expected)
        self.admit(
            archive, replay_receipt, expected, objects, catalog, attempt=next_attempt
        )
        self.assertEqual(catalog.entries, accepted_catalog)

        name, payload = driver_member(archive)
        manifest = ("identity.json", encode(self.identity))
        changed = pack_members([manifest, (name, payload + b"\0")])
        changed_claim = archive_claim(changed)
        self.assertNotEqual(changed_claim, expected)
        for attempt, conflict in [
            (CURRENT, "fixture.tar"),
            (("fixture-run", 4), "catalog"),
        ]:
            with self.subTest(attempt=attempt):
                changed_receipt = fixture_receipt(self.identity, attempt, changed_claim)
                with self.assertRaisesRegex(
                    ValueError, f"insert-only conflict.*{conflict}"
                ):
                    self.admit(
                        changed,
                        changed_receipt,
                        changed_claim,
                        objects,
                        catalog,
                        attempt=attempt,
                    )
                self.assertEqual(catalog.entries, accepted_catalog)
                self.assertEqual(
                    {key: objects.entries[key] for key in accepted_objects},
                    accepted_objects,
                )

    def test_retry_after_second_insert_failure_keeps_first_bytes_and_finishes(self):
        archive, expected, objects, catalog = self.handoff()
        receipt = fixture_receipt(self.identity, CURRENT, expected)
        insert = objects.insert

        def fail_receipt(key, data):
            if key[-1] == "receipt.json":
                raise OSError("simulated second insert failure")
            insert(key, data)

        with (
            patch.object(objects, "insert", side_effect=fail_receipt),
            self.assertRaisesRegex(OSError, "second insert failure"),
        ):
            self.admit(archive, receipt, expected, objects, catalog)
        (first,) = objects.entries
        self.assertEqual(first[-1], "fixture.tar")
        self.assertEqual(objects.entries[first], archive)
        self.assertEqual(catalog.entries, {})

        self.admit(archive, receipt, expected, objects, catalog)
        self.assertEqual(objects.entries[first], archive)
        self.assertCountEqual(objects.entries.values(), [archive, receipt])
        self.assertEqual(len(catalog.entries), 1)
