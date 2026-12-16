import bz2
import dataclasses
import hashlib
import importlib.util
import inspect
import io
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name: str, relative: str):
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, ROOT / relative)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


fx = load("snapd_fixtures", "tests/snapd_fixtures.py")
producer = fx.producer
image = fx.image

FINGERPRINT = "4f50a6114cd5c6976a7f1179655a4b02f577861e"
CAPABILITY = struct.pack("<IIIII", 0x02000000, 0x012C000F, 0, 0, 0)
SELINUX = "system_u:object_r:snappy_exec_t:s0"
HAVE_SQUASHFS = os.access(image.MKSQUASHFS, os.X_OK) and os.access(image.UNSQUASHFS, os.X_OK)


class TemporaryCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)


class CpioTest(unittest.TestCase):
    def test_regular_files_are_returned_with_normalised_paths(self) -> None:
        data = fx.cpio_archive(
            fx.cpio_member("./usr", 0o040755),
            fx.cpio_member("./usr/bin/tool", 0o100755, b"abc"),
            fx.cpio_member("./usr/bin/link", 0o120777, b"tool"),
            fx.cpio_member("./usr/bin/odd", 0o100644, b"abcde", inode=9),
            tail=b"\0" * 512,
        )
        self.assertEqual(
            producer.parse_cpio(data), {"/usr/bin/tool": b"abc", "/usr/bin/odd": b"abcde"}
        )

    def test_hard_links_share_the_content_stored_on_one_member(self) -> None:
        data = fx.cpio_archive(
            fx.cpio_member("./usr/bin/a", 0o100755, b"", inode=5, links=2),
            fx.cpio_member("./usr/bin/b", 0o100755, b"shared", inode=5, links=2),
        )
        self.assertEqual(
            producer.parse_cpio(data), {"/usr/bin/a": b"shared", "/usr/bin/b": b"shared"}
        )

    def test_hard_links_with_two_contents_are_ambiguous(self) -> None:
        data = fx.cpio_archive(
            fx.cpio_member("./usr/a", 0o100755, b"x", inode=5, links=2),
            fx.cpio_member("./usr/b", 0o100755, b"y", inode=5, links=2),
        )
        with self.assertRaises(ValueError):
            producer.parse_cpio(data)

    def test_malformed_archives_are_rejected(self) -> None:
        good = fx.cpio_archive(fx.cpio_member("./usr/a", 0o100644, b"abc"))
        cases = {
            "empty": b"",
            "bad magic": b"070702" + good[6:],
            "non-hex": good[:6] + b"zzzzzzzz" + good[14:],
            "truncated header": good[:50],
            "truncated body": good[:130],
            "missing trailer": fx.cpio_member("./usr/a", 0o100644, b"abc"),
            "garbage after trailer": fx.cpio_archive(
                fx.cpio_member("./usr/a", 0o100644, b"abc"), tail=b"junk"),
            "duplicate": fx.cpio_archive(
                fx.cpio_member("./usr/a", 0o100644, b"1"), fx.cpio_member("./usr/a", 0o100644, b"2")),
            "absolute name": fx.cpio_archive(fx.cpio_member("/usr/a", 0o100644)),
            "bare name": fx.cpio_archive(fx.cpio_member("usr/a", 0o100644)),
            "non-ascii": fx.cpio_archive(fx.cpio_member("./usr/\u00e9", 0o100644)),
            "trailer with data": fx.cpio_member("TRAILER!!!", 0, b"x"),
        }
        for label, data in cases.items():
            with self.subTest(label), self.assertRaises(ValueError):
                producer.parse_cpio(data)

    def test_size_limits(self) -> None:
        data = fx.cpio_archive(fx.cpio_member("./usr/a", 0o100644, b"abcd"))
        with self.assertRaises(ValueError):
            producer.parse_cpio(data, max_file=3)
        two = fx.cpio_archive(
            fx.cpio_member("./usr/a", 0o100644, b"abc", inode=1),
            fx.cpio_member("./usr/b", 0o100644, b"abc", inode=2),
        )
        with self.assertRaises(ValueError):
            producer.parse_cpio(two, max_total=5)


class FileListingTest(unittest.TestCase):
    LINE = "/usr/bin/tool\t33261\troot\troot\t0\t\t3\t" + hashlib.sha256(b"abc").hexdigest()

    def test_parsing(self) -> None:
        records = producer.parse_file_listing(self.LINE + "\n")
        self.assertEqual(records[0].path, "/usr/bin/tool")
        self.assertEqual((records[0].mode, records[0].size), (33261, 3))
        self.assertEqual(producer.parse_file_listing(""), [])

    def test_malformed_listings_are_rejected(self) -> None:
        for text in (self.LINE, self.LINE + "\textra\n", "a\tb\n", self.LINE.replace("33261", "x") + "\n",
                     self.LINE.replace("\t3\t", "\t-3\t") + "\n"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                producer.parse_file_listing(text)

    def record(self, **changes):
        base = {"path": "/usr/bin/tool", "mode": 0o100755, "user": "root", "group": "root",
                "flags": 0, "target": "", "size": 3, "digest": hashlib.sha256(b"abc").hexdigest()}
        return producer.FileRecord(**{**base, **changes})

    def test_payload_assembly(self) -> None:
        entries = producer.build_payload(
            [
                self.record(),
                self.record(path="/usr/bin", mode=0o040755, size=0, digest=""),
                self.record(path="/usr/bin/link", mode=0o120777, target="tool", size=4, digest=""),
                self.record(path="/usr/empty", size=0, digest=""),
                self.record(path="/var/ghost", flags=producer.RPMFILE_GHOST, size=0, digest=""),
            ],
            {"/usr/bin/tool": b"abc", "/usr/empty": b""},
        )
        self.assertEqual(
            [(e.path, e.kind) for e in entries],
            [("/usr/bin/tool", "file"), ("/usr/bin", "directory"),
             ("/usr/bin/link", "symlink"), ("/usr/empty", "file")],
        )

    def test_payload_mismatches_are_rejected(self) -> None:
        good = {"/usr/bin/tool": b"abc"}
        cases = {
            "missing content": ([self.record()], {}),
            "extra content": ([self.record()], {**good, "/usr/other": b"x"}),
            "wrong content": ([self.record()], {"/usr/bin/tool": b"abd"}),
            "wrong size": ([self.record(size=4)], good),
            "no digest": ([self.record(digest="")], good),
            "duplicate": ([self.record(), self.record()], good),
            "empty symlink target": ([self.record(mode=0o120777, target="", size=0, digest="")], {}),
            "fifo": ([self.record(mode=0o010644, size=0, digest="")], {}),
            "device": ([self.record(mode=0o020644, size=0, digest="")], {}),
        }
        for label, (records, contents) in cases.items():
            with self.subTest(label), self.assertRaises(ValueError):
                producer.build_payload(records, contents)


def evidence(paths, fingerprint=FINGERPRINT) -> bytes:
    return "".join(
        f"{path}:\n    Header OpenPGP V4 RSA/SHA256 signature, key fingerprint: {fingerprint}: OK\n"
        "    Header SHA256 digest: OK\n    Payload SHA256 digest: OK\n"
        for path in paths
    ).encode()


class FakeRunner:
    def __init__(self, **options) -> None:
        self.calls: list[tuple] = []
        self.works: list[Path] = []
        self.evidence = options.get("evidence", evidence)
        self.status = options.get("status", {})
        self.listing = options.get("listing", b"")
        self.algorithm = options.get("algorithm", b"8\n")
        self.cpio = options.get("cpio", b"")
        self.identities = options.get(
            "identities",
            [b"snap-confine 0 2.77.1 0.fc45 x86_64\n", b"snapd 0 2.77.1 0.fc45 x86_64\n",
             b"snapd-selinux 0 2.77.1 0.fc45 noarch\n"],
        )

    def __call__(self, argv, *, limit, work, merge_stderr=False):
        self.calls.append((list(argv), limit, merge_stderr))
        self.works.append(work)
        tool = Path(argv[0]).name
        if tool == "rpmkeys":
            return self.status.get(tool, 0), self.evidence(argv[argv.index("--verbose") + 1:])
        if tool == "rpm2cpio":
            return self.status.get(tool, 0), self.cpio
        if "--import" in argv:
            return self.status.get("import", 0), b""
        template = argv[argv.index("--qf") + 1]
        if template.startswith("["):
            return self.status.get("listing", 0), self.listing
        if "FILEDIGESTALGO" in template:
            return 0, self.algorithm
        return self.status.get("identity", 0), self.identities[int(Path(argv[-1]).stem)]


class SystemRpmBackendTest(unittest.TestCase):
    blobs = (b"first", b"second", b"third")

    def test_authentication_without_scriptlets_in_a_disposable_database(self) -> None:
        runner = FakeRunner()
        identities = producer.SystemRpmBackend(runner).authenticate(b"key", self.blobs)
        self.assertEqual(
            [identity.nevra for identity in identities],
            [producer.RPM_NEVRAS[name] for name in producer.RPM_NAMES],
        )
        argvs = [call[0] for call in runner.calls]
        self.assertEqual([Path(argv[0]).name for argv in argvs], ["rpm", "rpmkeys", "rpm", "rpm", "rpm"])
        self.assertIn("--import", argvs[0])
        self.assertIn("--checksig", argvs[1])
        forbidden = {"-i", "-U", "-F", "-e", "--install", "--upgrade", "--erase", "--scripts",
                     "--root", "--eval"}
        work = runner.works[0]
        for argv in argvs:
            self.assertFalse(forbidden & set(argv))
            if Path(argv[0]).name in ("rpm", "rpmkeys"):
                self.assertEqual(argv[argv.index("--dbpath") + 1], f"{work}/rpmdb")
                self.assertIn("--noplugins", argv)
                self.assertIn("_keyring rpmdb", argv)
        self.assertTrue(all(argv[0].startswith("/usr/bin/") for argv in argvs))
        self.assertFalse(work.exists())
        self.assertEqual(len(set(runner.works)), 1)

    def test_evidence_must_match_exactly(self) -> None:
        def altered(paths):
            return evidence(paths).replace(b"Payload SHA256 digest: OK", b"Payload SHA256 digest: NOT OK")

        cases = {
            "wrong key": lambda paths: evidence(paths, "0" * 40),
            "bad payload": altered,
            "short": lambda paths: evidence(paths[:-1]),
            "extra warning": lambda paths: evidence(paths) + b"warning: something\n",
            "reordered": lambda paths: evidence(paths[::-1]),
            "empty": lambda paths: b"",
            "unsigned": lambda paths: b"".join(
                f"{p}:\n    Header SHA256 digest: OK\n".encode() for p in paths),
        }
        for label, function in cases.items():
            with self.subTest(label), self.assertRaises(ValueError):
                producer.SystemRpmBackend(FakeRunner(evidence=function)).authenticate(b"k", self.blobs)

    def test_tool_failures_and_malformed_identities_are_rejected(self) -> None:
        for status in ({"import": 1}, {"rpmkeys": 1}, {"identity": 1}):
            with self.subTest(status=status), self.assertRaises(ValueError):
                producer.SystemRpmBackend(FakeRunner(status=status)).authenticate(b"k", self.blobs)
        for identities in ([b"snapd 0 2.77.1\n"] * 3, [b"a 0 1 2 x\nb 0 1 2 x\n"] * 3,
                           [b"snapd 0 2.77.1 0.fc45 x86_64"] * 3):
            with self.subTest(identities=identities), self.assertRaises(ValueError):
                producer.SystemRpmBackend(FakeRunner(identities=identities)).authenticate(b"k", self.blobs)

    def test_payload_reads_header_and_cpio_without_installation(self) -> None:
        listing = (
            "/usr/bin/tool\t33261\troot\troot\t0\t\t3\t" + hashlib.sha256(b"abc").hexdigest() + "\n"
            "/usr/bin\t16877\troot\troot\t0\t\t0\t\n"
        ).encode()
        runner = FakeRunner(listing=listing,
                            cpio=fx.cpio_archive(fx.cpio_member("./usr/bin/tool", 0o100755, b"abc")))
        entries = producer.SystemRpmBackend(runner).payload(b"rpm")
        self.assertEqual([(e.path, e.content) for e in entries],
                         [("/usr/bin/tool", b"abc"), ("/usr/bin", b"")])
        self.assertEqual([Path(call[0][0]).name for call in runner.calls],
                         ["rpm", "rpm", "rpm2cpio"])
        self.assertFalse(runner.works[0].exists())

    def test_payload_rejections(self) -> None:
        line = "/usr/bin/tool\t33261\troot\troot\t0\t\t3\t" + hashlib.sha256(b"abc").hexdigest() + "\n"
        cpio = fx.cpio_archive(fx.cpio_member("./usr/bin/tool", 0o100755, b"abc"))
        for label, options in {
            "digest algorithm": {"listing": line.encode(), "cpio": cpio, "algorithm": b"2\n"},
            "listing failure": {"listing": line.encode(), "cpio": cpio, "status": {"listing": 1}},
            "cpio failure": {"listing": line.encode(), "cpio": cpio, "status": {"rpm2cpio": 1}},
            "missing payload": {"listing": line.encode(), "cpio": fx.cpio_archive()},
            "bad listing": {"listing": b"\xff\n", "cpio": cpio},
        }.items():
            with self.subTest(label), self.assertRaises(ValueError):
                producer.SystemRpmBackend(FakeRunner(**options)).payload(b"rpm")

    def test_empty_rpm_skips_the_digest_algorithm_query(self) -> None:
        runner = FakeRunner(listing=b"", cpio=fx.cpio_archive(), algorithm=b"(none)\n")
        self.assertEqual(producer.SystemRpmBackend(runner).payload(b"rpm"), [])


class RunBoundedTest(TemporaryCase):
    def test_environment_is_minimal(self) -> None:
        status, output = producer.run_bounded(["/usr/bin/env"], limit=4096, work=self.directory)
        self.assertEqual(status, 0)
        variables = dict(line.split("=", 1) for line in output.decode().splitlines())
        self.assertEqual(set(variables), {"PATH", "LC_ALL", "HOME", "TMPDIR"})

    def test_exit_status_and_stderr_merge(self) -> None:
        self.assertEqual(
            producer.run_bounded(["/usr/bin/false"], limit=10, work=self.directory), (1, b""))
        self.assertEqual(
            producer.run_bounded(["/usr/bin/sh", "-c", "echo out; echo err >&2"], limit=100,
                                 work=self.directory, merge_stderr=True),
            (0, b"out\nerr\n"))
        self.assertEqual(
            producer.run_bounded(["/usr/bin/sh", "-c", "echo err >&2"], limit=100,
                                 work=self.directory)[1], b"")

    def test_output_limit(self) -> None:
        with self.assertRaises(ValueError):
            producer.run_bounded(["/usr/bin/head", "-c", "1000", "/dev/zero"], limit=10,
                                 work=self.directory)


def sample_entries() -> list:
    E = image.Entry
    return [
        E("usr", "directory", 0o755, 0, 0),
        E("usr/bin", "directory", 0o755, 0, 0),
        E("usr/bin/data", "file", 0o644, 0, 0, content=b"data"),
        E("usr/bin/link", "symlink", 0o777, 0, 0, target="tool"),
        E("usr/bin/tool", "file", 0o755, 0, 0, content=b"tool", filecaps="0x012c000f", selinux=SELINUX),
    ]


class ImageEntriesTest(unittest.TestCase):
    def test_capability_encoding_is_permitted_only_revision_two(self) -> None:
        value = image.capability_xattr("0x012c000f")
        self.assertEqual(value, CAPABILITY)
        self.assertEqual(struct.unpack("<I", value[:4])[0] & 1, 0)

    def test_invalid_capabilities(self) -> None:
        for value in ("0x12c000f", "012c000f", "0X012C000F", "0x012C000F", "0x00000000",
                      "0x012c000fg", None, 5, "0x012c000f\n"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                image.capability_xattr(value)

    def test_selinux_contexts(self) -> None:
        for value in (SELINUX, "system_u:object_r:bin_t:s0-s0:c0.c1023", "u:r:t:s0:c1,c2"):
            with self.subTest(value=value):
                self.assertEqual(image.validate_selinux_context(value), value)
        for value in ("", "a:b:c", "a:b:c:s0\n", "a b:c:d:s0", "a:b:c:s0=1", "a:b:c:s0\\n",
                      "system_u:object_r:snappy_exec_t:s0\u00e9", "A:b:c:s0", "a:b:c:S0",
                      "a:b:c:s0 ", "a:b:c:s0\0", "x" * 300, None, b"a:b:c:s0", "a:b:c:s"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                image.validate_selinux_context(value)

    def test_mls_mcs_levels_are_ordered_and_dominated(self) -> None:
        prefix = "system_u:object_r:bin_t:"
        valid = (
            "s0", "s9", "s15", "s0:c0", "s0:c5.c5", "s0:c0.c1023", "s0-s0", "s0-s1",
            "s0-s0:c0.c1023", "s0:c0.c1023-s0:c0.c1023", "s0:c0.c2,c3-s0:c0.c5",
            "s0:c1,c3.c5-s1:c0.c10", "s0:c1,c2,c4-s15:c0.c1023", "s1:c9999",
        )
        for level in valid:
            with self.subTest(level=level):
                self.assertEqual(image.validate_selinux_context(prefix + level), prefix + level)
        invalid = (
            "s9-s0", "s1-s0:c0", "s0:c10.c2", "s0:c5-s0:c1", "s0:c1-s0", "s0-s0:c1,c3-s1",
            "s0:c0.c1023-s0:c0.c1022", "s0:c1,c1", "s0:c3,c1", "s0:c1.c5,c3", "s0:c1.c5,c5",
            "s0:c1.c5,c2.c7", "s0:c1,", "s0:,c1", "s0:", "s0:c", "s0:c1..c2", "s0:c1.c2.c3",
            "s0:c1.2", "s0:c01", "s0:c1.c02", "s00", "s01", "s16000", "s0:c10000", "s0:cc1",
            "s0-s1-s2", "s0-", "-s0", "s0--s1", "s0::c1", "s0:c1:c2", "s0:c1.c2:c3", "s:c1",
            "s0:C1", "s0:c-1", "s0:c1 ", "s0-s1:", "s0:c1-s0:c2-s1",
        )
        for level in invalid:
            with self.subTest(level=level), self.assertRaises(ValueError):
                image.validate_selinux_context(prefix + level)

    def test_entries_with_inverted_levels_are_rejected(self) -> None:
        for context in ("system_u:object_r:bin_t:s9-s0", "system_u:object_r:bin_t:s0:c10.c2"):
            entries = [
                dataclasses.replace(entry, selinux=context) if entry.path == "usr/bin/tool"
                else entry
                for entry in sample_entries()
            ]
            with self.subTest(context=context), self.assertRaises(ValueError):
                image.validate_entries(entries)
            with self.subTest(context=context), self.assertRaises(ValueError):
                image.tar_stream(entries)

    def test_valid_entries(self) -> None:
        image.validate_entries(sample_entries())

    def test_rejected_entries(self) -> None:
        E = image.Entry
        base = sample_entries()

        def replace(index, **changes):
            copy = list(base)
            copy[index] = dataclasses.replace(base[index], **changes)
            return copy

        cases = {
            "empty": [],
            "no usr": base[1:],
            "outside usr": [E("etc", "directory", 0o755, 0, 0)],
            "unordered": [base[0], base[2], base[1]],
            "duplicate": [base[0], base[0]],
            "missing parent": [base[0], E("usr/a/b", "file", 0o644, 0, 0)],
            "parent is a file": [*base[:3], E("usr/bin/data/x", "file", 0o644, 0, 0)],
            "traversal": [base[0], E("usr/..", "directory", 0o755, 0, 0)],
            "space": [base[0], E("usr/a b", "file", 0o644, 0, 0)],
            "forbidden name": [*base[:2], E("usr/bin/snappy.pp.bz2", "file", 0o644, 0, 0)],
            "bad kind": replace(2, kind="device"),
            "bool mode": replace(2, mode=True),
            "big mode": replace(2, mode=0o10000),
            "negative uid": replace(2, uid=-1),
            "string gid": replace(2, gid="0"),
            "big uid": replace(2, uid=2**32),
            "file with target": replace(2, target="x"),
            "symlink without target": replace(3, target=""),
            "symlink with space": replace(3, target="a b"),
            "directory with content": replace(1, content=b"x"),
            "symlink with content": replace(3, content=b"x"),
            "caps on directory": replace(1, filecaps="0x012c000f"),
            "caps on symlink": replace(3, filecaps="0x012c000f"),
            "bad caps": replace(4, filecaps="12"),
            "bad context": replace(4, selinux="a b"),
            "text content": replace(2, content="text"),
        }
        for label, entries in cases.items():
            with self.subTest(label), self.assertRaises(ValueError):
                image.validate_entries(entries)

    def test_payload_limits(self) -> None:
        entries = sample_entries()
        with unittest.mock.patch.object(image, "MAX_FILE_SIZE", 3), self.assertRaises(ValueError):
            image.validate_entries(entries)
        with unittest.mock.patch.object(image, "MAX_TOTAL_SIZE", 7), self.assertRaises(ValueError):
            image.validate_entries(entries)
        with unittest.mock.patch.object(image, "MAX_ENTRIES", 4), self.assertRaises(ValueError):
            image.validate_entries(entries)


class TarStreamTest(TemporaryCase):
    def squash(self, entries) -> fx.FakeSquash:
        backend = fx.FakeSquash()
        backend.create(image.tar_stream(entries), self.directory / "tar.raw")
        return backend

    def test_stream_is_lazy_deterministic_and_block_aligned(self) -> None:
        stream = image.tar_stream(sample_entries())
        self.assertTrue(inspect.isgenerator(stream))
        data = b"".join(stream)
        self.assertEqual(data, b"".join(image.tar_stream(sample_entries())))
        self.assertEqual(len(data) % 512, 0)
        self.assertEqual(data[-1024:], bytes(1024))

    def test_members_modes_and_xattrs_round_trip_through_tarfile(self) -> None:
        members = {member.name: member for member, _ in self.squash(sample_entries()).members()}
        self.assertEqual(list(members), [entry.path for entry in sample_entries()])
        tool = members["usr/bin/tool"]
        self.assertEqual((tool.mode, tool.uid, tool.gid, tool.mtime, tool.uname, tool.gname),
                         (0o755, 0, 0, 0, "", ""))
        self.assertEqual(tool.pax_headers["SCHILY.xattr.security.capability"].encode("utf-8", "surrogateescape"),
                         CAPABILITY)
        self.assertEqual(tool.pax_headers["SCHILY.xattr.security.selinux"].encode(),
                         SELINUX.encode() + b"\0")
        self.assertEqual(members["usr/bin/link"].linkname, "tool")
        self.assertFalse(members["usr/bin/data"].pax_headers)
        self.assertTrue(members["usr/bin"].isdir())

    def test_long_names_links_and_ids_use_pax_records(self) -> None:
        E = image.Entry
        long = "usr/" + "a" * 60 + "/" + "b" * 60
        entries = [
            E("usr", "directory", 0o755, 0, 0),
            E("usr/" + "a" * 60, "directory", 0o755, 0, 0),
            E(long, "directory", 0o755, 0, 0),
            E(long + "/file", "file", 0o644, 5_000_000, 6_000_000, content=b"x"),
            E(long + "/link", "symlink", 0o777, 0, 0, target="x" * 150),
        ]
        members = {m.name: m for m, _ in self.squash(entries).members()}
        self.assertEqual(members[long + "/file"].uid, 5_000_000)
        self.assertEqual(members[long + "/file"].gid, 6_000_000)
        self.assertEqual(members[long + "/link"].linkname, "x" * 150)

    def test_stream_validates_before_emitting(self) -> None:
        with self.assertRaises(ValueError):
            image.tar_stream([image.Entry("etc", "directory", 0o755, 0, 0)])

    def test_pax_record_lengths_are_self_consistent(self) -> None:
        for size in (1, 5, 90, 91, 92, 99, 100, 101, 995, 996):
            record = image._pax_record("path", b"x" * size)
            length, _, rest = record.partition(b" ")
            self.assertEqual(int(length), len(record))
            self.assertTrue(rest.endswith(b"\n"))


class BuildImageTest(TemporaryCase):
    def test_success_publishes_one_private_file_and_no_temporary_state(self) -> None:
        backend = fx.FakeSquash()
        result = image.build_image(sample_entries(), self.directory / "out.raw", backend=backend)
        out = self.directory / "out.raw"
        self.assertEqual(sorted(path.name for path in self.directory.iterdir()), ["out.raw"])
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        self.assertEqual(result, {"sha256": hashlib.sha256(out.read_bytes()).hexdigest(),
                                  "size": out.stat().st_size})

    def test_existing_output_and_missing_parent(self) -> None:
        (self.directory / "out.raw").write_bytes(b"keep")
        with self.assertRaises(ValueError):
            image.build_image(sample_entries(), self.directory / "out.raw", backend=fx.FakeSquash())
        self.assertEqual((self.directory / "out.raw").read_bytes(), b"keep")
        self.assertEqual(sorted(p.name for p in self.directory.iterdir()), ["out.raw"])
        with self.assertRaises(ValueError):
            image.build_image(sample_entries(), self.directory / "missing" / "x.raw",
                              backend=fx.FakeSquash())

    def test_backend_failure_leaves_nothing_behind(self) -> None:
        with self.assertRaises(ValueError):
            image.build_image(sample_entries(), self.directory / "out.raw",
                              backend=fx.FakeSquash(fail=True))
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_forbidden_policy_name_is_refused_before_the_backend_runs(self) -> None:
        entries = [*sample_entries()[:2], image.Entry("usr/bin/snappy.pp.bz2", "file", 0o644, 0, 0)]
        backend = fx.FakeSquash()
        with self.assertRaises(ValueError):
            image.build_image(entries, self.directory / "out.raw", backend=backend)
        self.assertEqual(backend.tar, b"")

    def test_listing_mutations_are_detected(self) -> None:
        marker = b"#\n# START OF DATA"

        def drop(needle):
            return lambda raw: b"\n".join(
                line for line in raw.split(b"\n") if needle not in line
            )

        mutations = {
            "root mode": lambda raw: raw.replace(b"/ D 0 755 0 0", b"/ D 0 777 0 0"),
            "setuid": lambda raw: raw.replace(b"usr/bin/tool R 0 755", b"usr/bin/tool R 0 4755"),
            "uid": lambda raw: raw.replace(b"usr/bin/data R 0 644 0 0", b"usr/bin/data R 0 644 1 0"),
            "gid": lambda raw: raw.replace(b"usr/bin/data R 0 644 0 0", b"usr/bin/data R 0 644 0 1"),
            "directory mode": lambda raw: raw.replace(b"usr/bin D 0 755", b"usr/bin D 0 700"),
            "extra entry": lambda raw: raw.replace(marker, b"usr/evil R 0 644 0 0 0 0 0\n" + marker),
            "policy smuggled": lambda raw: raw.replace(
                marker, b"usr/bin/snappy.pp.bz2 R 0 644 0 0 0 0 0\n" + marker),
            "missing entry": drop(b"usr/bin/link"),
            "capability dropped": drop(b"security.capability"),
            "selinux dropped": drop(b"security.selinux"),
            "extra xattr": lambda raw: raw.replace(
                b"usr/bin/data R 0 644 0 0 4 0 0\n", b"usr/bin/data R 0 644 0 0 4 0 0\n"
                b"usr/bin/data x user.x=0tx\n"),
            "capability changed": lambda raw: raw.replace(b"security.capability=0t", b"security.capability=0tX"),
            "capability escape": lambda raw: raw.replace(b"security.capability=0t", b"security.capability=0t\\9"),
            "xattr encoding": lambda raw: raw.replace(b"security.selinux=0t", b"security.selinux=0b"),
            "symlink target": lambda raw: raw.replace(b"usr/bin/link S 0 777 0 0 tool", b"usr/bin/link S 0 777 0 0 other"),
            "content": lambda raw: raw[:-4] + b"dxta",
            "trailing data": lambda raw: raw + b"x",
            "missing data marker": lambda raw: raw.replace(b"START OF DATA", b"START OF DATX"),
            "timestamp": lambda raw: raw.replace(b"usr/bin D 0 ", b"usr/bin D 1 "),
            "unsupported type": lambda raw: raw.replace(b"usr/bin/link S", b"usr/bin/link B"),
            "non-ascii": lambda raw: raw.replace(b"usr/bin D", b"usr/b\xc3\xafn D"),
            "duplicate line": lambda raw: raw.replace(b"usr/bin D 0 755 0 0\n", b"usr/bin D 0 755 0 0\nusr/bin D 0 755 0 0\n"),
            "bad file extent": lambda raw: raw.replace(b"usr/bin/data R 0 644 0 0 4 0 0", b"usr/bin/data R 0 644 0 0 4 x 0"),
            "extent beyond data": lambda raw: raw.replace(b"usr/bin/data R 0 644 0 0 4 0 0", b"usr/bin/data R 0 644 0 0 4 99 0"),
            "size mismatch": lambda raw: raw.replace(b"usr/bin/data R 0 644 0 0 4 0 0", b"usr/bin/data R 0 644 0 0 3 0 0"),
        }
        for label, transform in mutations.items():
            with self.subTest(label):
                backend = fx.FakeSquash(transform=transform)
                with self.assertRaises(ValueError):
                    image.build_image(sample_entries(), self.directory / "out.raw", backend=backend)
                self.assertEqual(list(self.directory.iterdir()), [])
        image.build_image(sample_entries(), self.directory / "ok.raw", backend=fx.FakeSquash())


@unittest.skipUnless(HAVE_SQUASHFS, "squashfs-tools are not installed")
class RealSquashTest(TemporaryCase):
    def test_real_tools_build_a_verified_deterministic_image(self) -> None:
        first = image.build_image(sample_entries(), self.directory / "a.raw")
        second = image.build_image(sample_entries(), self.directory / "b.raw")
        self.assertEqual(first, second)
        listing = image.SystemSquashBackend().pseudo(self.directory / "a.raw").decode("latin-1")
        self.assertIn("usr/bin/tool x security.capability=0t", listing)
        self.assertIn("usr/bin/tool x security.selinux=0t" + SELINUX, listing)
        self.assertNotIn("snappy.pp.bz2", listing)
        self.assertEqual(sorted(p.name for p in self.directory.iterdir()), ["a.raw", "b.raw"])

    def test_real_listing_matches_independently_for_all_kinds(self) -> None:
        image.build_image(sample_entries(), self.directory / "a.raw")
        raw = image.SystemSquashBackend().pseudo(self.directory / "a.raw")
        image.verify_listing(raw, sample_entries())
        changed = [*sample_entries()[:2], image.Entry("usr/bin/data", "file", 0o644, 0, 0, content=b"DATA")]
        with self.assertRaises(ValueError):
            image.verify_listing(raw, changed)

    def test_corrupted_images_are_refused(self) -> None:
        path = self.directory / "a.raw"
        image.build_image(sample_entries(), path)
        original = path.read_bytes()
        backend = image.SystemSquashBackend()
        refused = 0
        for offset in (4, 20, 40, 100, 110, 130):
            damaged = bytearray(original)
            damaged[offset] ^= 0xFF
            (self.directory / "bad.raw").write_bytes(bytes(damaged))
            try:
                image.verify_listing(backend.pseudo(self.directory / "bad.raw"), sample_entries())
            except ValueError:
                refused += 1
        self.assertGreaterEqual(refused, 4)

    def test_backend_error_paths(self) -> None:
        backend = image.SystemSquashBackend(mksquashfs="/usr/bin/false")
        with self.assertRaises(ValueError):
            backend.create(image.tar_stream(sample_entries()), self.directory / "x.raw")
        with self.assertRaises(OSError):
            image.SystemSquashBackend(mksquashfs="/nonexistent/mksquashfs").create(
                [b""], self.directory / "y.raw")
        (self.directory / "z.raw").write_bytes(b"x")
        with self.assertRaises(ValueError):
            image.SystemSquashBackend().create(image.tar_stream(sample_entries()), self.directory / "z.raw")
        with self.assertRaises(ValueError):
            image.SystemSquashBackend().pseudo(self.directory / "missing.raw")
        with self.assertRaises(ValueError):
            image.SystemSquashBackend(unsquashfs="/usr/bin/false").pseudo(self.directory / "z.raw")
        (self.directory / "empty").write_bytes(b"")
        with self.assertRaises(ValueError):
            image.SystemSquashBackend().pseudo(self.directory / "empty")


class ExportPolicyTest(TemporaryCase):
    def setUp(self) -> None:
        super().setUp()
        self.inputs = fx.write_inputs(self.directory)
        self.output = self.directory / "policy.pp.bz2"

    def run_cli(self, tree=None, *, rpm=None, output=None, key=None, backend=None):
        services = producer.Services(rpm=backend or fx.FakeRpm(tree))
        out, err = io.BytesIO(), io.BytesIO()
        status = producer.main(
            ["export-policy", "--fedora-key", key or self.inputs["key"],
             "--rpm", rpm or self.inputs["rpms"]["snapd-selinux"],
             "--output", str(output or self.output)],
            services=services, stdout=out, stderr=err,
        )
        return status, out.getvalue(), err.getvalue()

    def test_happy_path_writes_private_file_and_emits_independent_metadata(self) -> None:
        previous = os.umask(0)
        try:
            status, out, err = self.run_cli()
        finally:
            os.umask(previous)
        self.assertEqual((status, err), (0, b""))
        self.assertEqual(self.output.read_bytes(), fx.POLICY_BZ2)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)
        expected = {
            "version": 1,
            "package": {
                "name": "snapd-selinux",
                "nevra": "snapd-selinux-0:2.77.1-0.fc45.noarch",
                "sha256": hashlib.sha256(fx.BLOBS["snapd-selinux"]).hexdigest(),
            },
            "policy": {
                "bz2_sha256": hashlib.sha256(fx.POLICY_BZ2).hexdigest(),
                "bz2_size": len(fx.POLICY_BZ2),
                "pp_sha256": hashlib.sha256(fx.POLICY_RAW).hexdigest(),
                "pp_size": len(fx.POLICY_RAW),
            },
            "fedora_key_sha256": hashlib.sha256(fx.KEY).hexdigest(),
        }
        self.assertEqual(out, producer.canonical_json(expected))

    def refused(self, status, out, err=b"") -> None:
        self.assertEqual((status, out), (1, b""))
        self.assertFalse(self.output.exists())

    def test_unauthenticated_rpm_is_refused_before_any_output(self) -> None:
        self.refused(*self.run_cli(backend=fx.FakeRpm(key=b"other")))

    def test_other_rpms_are_refused(self) -> None:
        self.refused(*self.run_cli(rpm=self.inputs["rpms"]["snapd"]))

    def test_wrong_nevra_is_refused(self) -> None:
        nevras = dict(producer.RPM_NEVRAS, **{"snapd-selinux": "snapd-selinux-0:9-0.fc45.noarch"})
        self.refused(*self.run_cli(backend=fx.FakeRpm(nevras=nevras)))

    def test_invalid_bzip2_streams_are_refused(self) -> None:
        valid = fx.POLICY_BZ2
        cases = {
            "corrupt": b"BZh9 not really bzip2",
            "truncated": valid[:-3],
            "trailing bytes": valid + b"tail",
            "concatenated": valid + valid,
            "empty stream": bz2.compress(b""),
            "decompressed over 8 MiB": bz2.compress(b"A" * (8 * 1024 * 1024 + 1)),
            "compressed over 8 MiB": bytes(8 * 1024 * 1024 + 1),
        }
        for label, policy in cases.items():
            with self.subTest(label):
                self.refused(*self.run_cli(fx.payloads(policy)))

    def test_policy_location_and_uniqueness(self) -> None:
        tree = fx.payloads()
        tree["snapd-selinux"].append(fx.item("/usr/share/selinux/packages/other/snappy.pp.bz2",
                                             content=fx.POLICY_BZ2))
        self.refused(*self.run_cli(tree))
        tree = fx.payloads()
        tree["snapd-selinux"][0] = fx.item("/etc/snappy.pp.bz2", content=fx.POLICY_BZ2)
        self.refused(*self.run_cli(tree))
        tree = fx.payloads()
        tree["snapd-selinux"].pop(0)
        self.refused(*self.run_cli(tree))
        tree = fx.payloads()
        tree["snapd-selinux"][0] = fx.item("/usr/share/selinux/packages/snappy.pp.bz2",
                                           "symlink", target="x")
        self.refused(*self.run_cli(tree))

    def test_output_mode_is_exactly_0600_under_a_restrictive_umask(self) -> None:
        previous = os.umask(0o277)
        try:
            status, _, _ = self.run_cli()
        finally:
            os.umask(previous)
        self.assertEqual(status, 0)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)

    def test_existing_output_is_never_overwritten(self) -> None:
        self.output.write_bytes(b"keep")
        status, out, _ = self.run_cli()
        self.assertEqual((status, out), (1, b""))
        self.assertEqual(self.output.read_bytes(), b"keep")

    def test_symlink_output_is_not_followed(self) -> None:
        target = self.directory / "target"
        self.output.symlink_to(target)
        status, out, _ = self.run_cli()
        self.assertEqual((status, out), (1, b""))
        self.assertFalse(target.exists())

    def test_missing_output_directory_and_unusable_key(self) -> None:
        self.refused(*self.run_cli(output=self.directory / "missing" / "policy"))
        self.refused(*self.run_cli(key=str(self.directory)))

    def test_export_calls_authentication_before_extraction(self) -> None:
        backend = fx.FakeRpm()
        self.run_cli(backend=backend)
        self.assertEqual([call[0] for call in backend.calls], ["authenticate", "payload"])


def trio_request(tree=None) -> bytes:
    hashes = {name: hashlib.sha256(blob).hexdigest() for name, blob in fx.BLOBS.items()}
    assembly = producer.assemble(tree or fx.payloads(), fx.OS_RELEASE)
    return producer.canonical_json(producer.request_document(assembly, hashes, fx.OS_RELEASE))


class BuildCommandTest(TemporaryCase):
    def setUp(self) -> None:
        super().setUp()
        self.inputs = fx.write_inputs(self.directory)
        self.squash = fx.FakeSquash()
        self.output = self.directory / "out"

    def run_cli(self, *extra, services=None, output=None):
        services = services or producer.Services(rpm=fx.FakeRpm(), squash=self.squash)
        out, err = io.BytesIO(), io.BytesIO()
        status = producer.main(
            ["build", "--fedora-key", self.inputs["key"], *fx.rpm_arguments(self.inputs["rpms"]),
             "--os-release", str(self.inputs["os_release"]),
             "--output-dir", str(output or self.output), *extra],
            services=services, stdout=out, stderr=err,
        )
        return status, out.getvalue(), err.getvalue()

    def members(self, squash=None) -> dict:
        return {member.name: (member, content) for member, content in (squash or self.squash).members()}

    def test_happy_path_outputs_and_inventory(self) -> None:
        status, out, err = self.run_cli()
        self.assertEqual((status, err), (0, b""))
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o700)
        self.assertEqual(sorted(p.name for p in self.output.iterdir()),
                         ["inventory.json", "luminusos-snapd.raw"])
        inventory = json.loads((self.output / "inventory.json").read_bytes())
        self.assertEqual(set(inventory), {"version", "rpms", "policy"})
        self.assertNotIn("package", inventory)
        self.assertNotIn("package", json.dumps(inventory))
        self.assertEqual(
            inventory["rpms"],
            {name: {"nevra": producer.RPM_NEVRAS[name],
                    "sha256": hashlib.sha256(fx.BLOBS[name]).hexdigest()}
             for name in producer.RPM_NAMES},
        )
        self.assertEqual(inventory["policy"], producer.policy_metadata(fx.POLICY_BZ2))
        self.assertEqual((self.output / "inventory.json").read_bytes(),
                         producer.canonical_json(inventory))
        self.assertEqual(stat.S_IMODE((self.output / "inventory.json").stat().st_mode), 0o600)
        report = json.loads(out)
        self.assertEqual(report["inventory"], inventory)
        image_file = self.output / "luminusos-snapd.raw"
        self.assertEqual(report["image"]["sha256"],
                         hashlib.sha256(image_file.read_bytes()).hexdigest())

    def test_tree_policy_exclusion_permissions_and_capabilities(self) -> None:
        self.run_cli()
        members = self.members()
        names = list(members)
        self.assertEqual(names, sorted(names))
        self.assertFalse([n for n in names if n.endswith("snappy.pp.bz2")])
        self.assertFalse([n for n in names if producer.masked_path(n)])
        self.assertFalse([n for n in names if not n.startswith("usr")])
        for path in (producer.DAEMON, producer.CONFINE):
            member, _ = members[path]
            self.assertEqual((member.mode, member.uid, member.gid), (0o755, 0, 0))
        with_xattrs = {n: m.pax_headers for n, (m, _) in members.items() if m.pax_headers}
        self.assertEqual(list(with_xattrs), [producer.CONFINE])
        self.assertEqual(
            list(with_xattrs[producer.CONFINE]), ["SCHILY.xattr.security.capability"])
        self.assertEqual(
            with_xattrs[producer.CONFINE]["SCHILY.xattr.security.capability"].encode(
                "utf-8", "surrogateescape"),
            CAPABILITY)
        self.assertTrue(all(m.uid == 0 and m.gid == 0 for m, _ in members.values()))
        self.assertEqual(members[producer.RELEASE_PATH][1], b"ID=fedora\nVERSION_ID=45\n")
        self.assertEqual(members[producer.RELEASE_PARENT][0].mode, 0o755)
        self.assertEqual(members[producer.CONFINE][1], b"confine")
        self.assertEqual(members["usr/bin/snapctl"][0].linkname, "../libexec/snapd/snapctl")

    def test_build_is_deterministic(self) -> None:
        self.run_cli()
        first = self.squash.tar
        second = fx.FakeSquash()
        services = producer.Services(rpm=fx.FakeRpm(), squash=second)
        self.assertEqual(self.run_cli(services=services, output=self.directory / "again")[0], 0)
        self.assertEqual(first, second.tar)

    def test_existing_output_directory_is_untouched(self) -> None:
        self.output.mkdir()
        (self.output / "keep").write_bytes(b"x")
        status, out, _ = self.run_cli()
        self.assertEqual((status, out), (1, b""))
        self.assertEqual([p.name for p in self.output.iterdir()], ["keep"])

    def test_failures_remove_the_directory_they_created(self) -> None:
        for squash in (fx.FakeSquash(fail=True),
                       fx.FakeSquash(transform=lambda raw: raw.replace(b"usr D 0 755", b"usr D 0 700"))):
            with self.subTest(squash=squash.fail):
                services = producer.Services(rpm=fx.FakeRpm(), squash=squash)
                status, out, _ = self.run_cli(services=services)
                self.assertEqual((status, out), (1, b""))
                self.assertFalse(self.output.exists())

    def test_unauthenticated_inputs_build_nothing(self) -> None:
        services = producer.Services(rpm=fx.FakeRpm(key=b"other"), squash=self.squash)
        status, out, _ = self.run_cli(services=services)
        self.assertEqual((status, out, self.squash.tar), (1, b"", b""))
        self.assertFalse(self.output.exists())

    def test_expected_request_binds_the_build(self) -> None:
        request = self.directory / "request.json"
        request.write_bytes(trio_request())
        self.assertEqual(self.run_cli("--expect-request", str(request))[0], 0)
        shutil.rmtree(self.output)
        other = fx.payloads()
        other["snapd"].append(fx.item("/usr/bin/extra", content=b"x"))
        request.write_bytes(trio_request(other))
        self.squash.tar = b""
        status, out, err = self.run_cli("--expect-request", str(request))
        self.assertEqual((status, out), (1, b""))
        self.assertIn(b"expected measurement request", err)
        self.assertFalse(self.output.exists())
        self.assertEqual(self.squash.tar, b"")

    def test_selinux_labels_are_applied_to_known_paths_only(self) -> None:
        labels = self.directory / "labels.json"
        labels.write_text(json.dumps({producer.CONFINE: SELINUX, "usr/bin/snap": "system_u:object_r:bin_t:s0"}))
        self.assertEqual(self.run_cli("--selinux-labels", str(labels))[0], 0)
        members = self.members()
        value = members[producer.CONFINE][0].pax_headers["SCHILY.xattr.security.selinux"]
        self.assertEqual(value.encode(), SELINUX.encode() + b"\0")
        self.assertIn("SCHILY.xattr.security.capability", members[producer.CONFINE][0].pax_headers)
        self.assertEqual(members["usr/bin/snap"][0].pax_headers["SCHILY.xattr.security.selinux"].encode(),
                         b"system_u:object_r:bin_t:s0\0")

    def test_invalid_label_files_are_refused(self) -> None:
        for label, content in {
            "unknown path": {"usr/nope": SELINUX},
            "generated path": {producer.RELEASE_PATH: SELINUX},
            "policy path": {"usr/share/selinux/packages/snappy.pp.bz2": SELINUX},
            "bad context": {producer.CONFINE: "system_u:object_r:snappy exec_t:s0"},
            "newline": {producer.CONFINE: SELINUX + "\n"},
            "inverted sensitivity": {producer.CONFINE: "system_u:object_r:bin_t:s9-s0"},
            "inverted categories": {producer.CONFINE: "system_u:object_r:bin_t:s0:c10.c2"},
            "low not dominated": {producer.CONFINE: "system_u:object_r:bin_t:s0:c5-s0:c1"},
            "not a string": {producer.CONFINE: 5},
            "not an object": [producer.CONFINE],
        }.items():
            with self.subTest(label):
                path = self.directory / "labels.json"
                path.write_text(json.dumps(content))
                status, out, _ = self.run_cli("--selinux-labels", str(path))
                self.assertEqual((status, out), (1, b""))
                self.assertFalse(self.output.exists())
        path = self.directory / "labels.json"
        path.write_text('{"usr/bin/snap": "a:b:c:s0", "usr/bin/snap": "a:b:c:s0"}')
        self.assertEqual(self.run_cli("--selinux-labels", str(path))[0], 1)

    def test_build_requires_three_rpms_and_known_options(self) -> None:
        err = io.BytesIO()
        arguments = ["build", "--fedora-key", self.inputs["key"], "--os-release",
                     str(self.inputs["os_release"]), "--output-dir", str(self.output)]
        for extra in ([], ["--rpm", self.inputs["rpms"]["snapd"]], ["--bogus"]):
            with self.subTest(extra=extra):
                self.assertEqual(
                    producer.main([*arguments, *extra], services=producer.Services(rpm=fx.FakeRpm()),
                                  stdout=io.BytesIO(), stderr=err), 2)
        self.assertFalse(self.output.exists())


@unittest.skipUnless(HAVE_SQUASHFS, "squashfs-tools are not installed")
class BuildWithRealSquashTest(TemporaryCase):
    def build(self, name: str):
        inputs = fx.write_inputs(self.directory)
        output = self.directory / name
        out, err = io.BytesIO(), io.BytesIO()
        status = producer.main(
            ["build", "--fedora-key", inputs["key"], *fx.rpm_arguments(inputs["rpms"]),
             "--os-release", str(inputs["os_release"]), "--output-dir", str(output)],
            services=producer.Services(rpm=fx.FakeRpm()), stdout=out, stderr=err,
        )
        self.assertEqual((status, err.getvalue()), (0, b""))
        return output

    def test_recipe_packs_the_image_inventory_and_separate_policy(self) -> None:
        output = self.build("build")
        policy = output / "snappy.pp.bz2"
        policy.write_bytes(fx.POLICY_BZ2)
        archive = self.directory / "snapd.tar"
        identity = {
            "commit": "a" * 40, "repository": "luminusOS/system-extensions",
            "workflow": ".github/workflows/fixture.yml", "run_id": 1, "attempt": 1,
        }
        target = {
            "version": "45.123456789abc", "manifest": "sha256:" + "b" * 64,
            "architecture": "x86_64", "kernel": "6.1.x86_64", "kernel_devel_sha256": "c" * 64,
        }
        subprocess.run([
            sys.executable, "-I", "-B", ROOT.parents[1] / "scripts/local-feature-candidate.py",
            "--recipe", ROOT / "recipe.json", "--producer", json.dumps(identity),
            "--target", json.dumps(target), "--output", archive,
            *(item for path in output.iterdir() for item in ("--payload", f"{path.name}={path}")),
        ], check=True, timeout=10)
        with tarfile.open(archive, "r:") as package:
            self.assertEqual(package.getnames(), [
                "candidate.json", "inventory.json", "luminusos-snapd.raw", "snappy.pp.bz2",
            ])
            manifest = json.load(package.extractfile("candidate.json"))
            self.assertEqual(manifest["feature_id"], "snapd")
            for path in output.iterdir():
                self.assertEqual(package.extractfile(path.name).read(), path.read_bytes())
                self.assertEqual(manifest["files"][path.name]["sha256"],
                                 hashlib.sha256(path.read_bytes()).hexdigest())

    def test_real_squashfs_image_is_deterministic_and_complete(self) -> None:
        first, second = self.build("one"), self.build("two")
        raw_first = (first / "luminusos-snapd.raw").read_bytes()
        self.assertEqual(raw_first, (second / "luminusos-snapd.raw").read_bytes())
        self.assertEqual(raw_first[:4], b"hsqs")
        self.assertEqual((first / "inventory.json").read_bytes(), (second / "inventory.json").read_bytes())
        listing = image.SystemSquashBackend().pseudo(first / "luminusos-snapd.raw")
        text = listing.split(b"# START OF DATA")[0].decode("ascii")
        self.assertIn(f"{producer.CONFINE} R 0 755 0 0 ", text)
        self.assertIn(f"{producer.DAEMON} R 0 755 0 0 ", text)
        self.assertIn(f"{producer.CONFINE} x security.capability=0t", text)
        self.assertEqual(text.count(" x security.capability="), 1)
        self.assertNotIn("snappy.pp.bz2", text)
        self.assertNotIn("usr/share/rpm", text)
        self.assertIn("usr/lib/extension-release.d D 0 755 0 0", text)


if __name__ == "__main__":
    unittest.main()
