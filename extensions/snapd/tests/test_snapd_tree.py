import bz2
import copy
import hashlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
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
release = load("snapd_release", "release.py")


class ReleaseTest(unittest.TestCase):
    def render(self, content: str) -> str:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "os-release"
            path.write_text(content, encoding="utf-8")
            return release.extension_release(path)

    def test_fedora_45_release(self) -> None:
        self.assertEqual(
            self.render('ID=fedora\nVERSION_ID="45"\n'), "ID=fedora\nVERSION_ID=45\n"
        )

    def test_sysext_level_takes_precedence(self) -> None:
        self.assertEqual(
            self.render('ID=fedora\nVERSION_ID=45\nSYSEXT_LEVEL="45.2"\n'),
            "ID=fedora\nSYSEXT_LEVEL=45.2\n",
        )

    def test_non_fedora_and_wrong_release_are_rejected(self) -> None:
        for content in ("ID=other\nVERSION_ID=45\n", "ID=fedora\nVERSION_ID=44\n"):
            with self.subTest(content=content), self.assertRaises(ValueError):
                self.render(content)

    def test_duplicate_key_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.render("ID=fedora\nID=fedora\nVERSION_ID=45\n")

    def test_invalid_compatibility_value_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.render('ID=fedora\nVERSION_ID=45\nSYSEXT_LEVEL="bad value"\n')

    def test_producer_uses_the_unmodified_sibling_release_module(self) -> None:
        source = (ROOT / "release.py").read_bytes()
        self.assertEqual(
            hashlib.sha256(source).hexdigest(),
            "d0310fdddc16cdcbb72e3661be95df585721a2044f69a98fec2e0356c45c54f7",
        )
        self.assertEqual(
            Path(producer.release.__file__).resolve(), ROOT / "release.py"
        )


def assembled(tree=None, os_release: bytes = fx.OS_RELEASE):
    return producer.assemble(tree if tree is not None else fx.payloads(), os_release)


def valid_request() -> dict:
    hashes = {name: hashlib.sha256(blob).hexdigest() for name, blob in fx.BLOBS.items()}
    return producer.request_document(assembled(), hashes, fx.OS_RELEASE)


class RequestSchemaTest(unittest.TestCase):
    def reject(self, mutate, message: str = "") -> None:
        request = copy.deepcopy(valid_request())
        mutate(request)
        with self.assertRaisesRegex(ValueError, message):
            producer.validate_request_schema(request)

    def record(self, request: dict, path: str) -> dict:
        return next(item for item in request["paths"] if item["path"] == path)

    def test_valid_request(self) -> None:
        self.assertIsNone(producer.validate_request_schema(valid_request()))

    def test_scalars_and_extra_or_missing_keys_rejected(self) -> None:
        for key, value in (
            ("version", True), ("version", 2), ("version", "1"),
            ("os_release_sha256", "A" * 64), ("os_release_sha256", "a" * 63),
            ("policy_sha256", None), ("extra", 1),
        ):
            with self.subTest(key=key, value=value):
                self.reject(lambda request, k=key, v=value: request.update({k: v}))
        self.reject(lambda request: request.pop("generated"), "fields")
        self.reject(lambda request: request.pop("policy_sha256"), "fields")

    def test_root_must_be_an_object(self) -> None:
        for value in ([], None, "x", 1):
            with self.subTest(value=value), self.assertRaises(ValueError):
                producer.validate_request_schema(value)

    def test_rpm_set_and_digests(self) -> None:
        self.reject(lambda request: request["rpms"].pop("snapd"))
        self.reject(lambda request: request["rpms"].update(other="c" * 64))
        self.reject(lambda request: request["rpms"].update(snapd="z" * 64))
        self.reject(lambda request: request["rpms"].update(snapd=7))
        self.reject(lambda request: request.update(rpms=[]))

    def test_generated_must_be_exactly_the_release_file(self) -> None:
        self.reject(lambda request: request.update(generated=[]), "generated")
        self.reject(lambda request: request.update(generated=["usr/lib/other"]), "generated")
        self.reject(lambda request: request.update(generated=[producer.RELEASE_PATH] * 2), "generated")
        self.reject(lambda request: request.update(generated=producer.RELEASE_PATH), "generated")

    def test_traversal_outside_usr_and_noncanonical_paths_rejected(self) -> None:
        for path in ("usr/../etc", "/usr/lib", "usr//lib", "etc", "usr/lib/../bin",
                     "usr/a b", "usr/./lib", "usr/lib/", "var/lib", "usr/" + "a" * 256, ""):
            with self.subTest(path=path):
                self.reject(lambda request, p=path: request["paths"][1].update(path=p))
        self.reject(lambda request: request["paths"][1].update(path=5))

    def test_unordered_duplicate_and_orphan_paths_rejected(self) -> None:
        self.reject(lambda request: request["paths"].reverse(), "unordered|parent")
        self.reject(lambda request: request["paths"].insert(1, dict(request["paths"][0])), "unordered")
        self.reject(lambda request: request["paths"].pop(1), "parent")
        self.reject(lambda request: request.update(paths=[]), "invalid paths")

    def test_parent_must_be_a_directory(self) -> None:
        self.reject(lambda request: self.record(request, "usr/lib").update(
            type="symlink", mode=0o777), "parent")
        self.reject(lambda request: self.record(request, "usr/libexec").update(type="file"), "parent")

    def test_release_parent_is_absent_and_attribute_free(self) -> None:
        parent = producer.RELEASE_PARENT
        self.reject(lambda request: self.record(request, parent).update(
            type="directory", mode=0o755, uid=0, gid=0))
        self.reject(lambda request: self.record(request, parent).update(mode=0o755))
        self.reject(lambda request: self.record(request, parent).update(filecaps=producer.FILECAPS))
        self.reject(lambda request: self.record(request, parent).update(uid=0))
        self.reject(lambda request: self.record(request, "usr/bin").update(
            type="absent", mode=None, uid=None, gid=None))

    def test_record_fields_and_value_types(self) -> None:
        self.reject(lambda request: request["paths"][0].update(xattrs={}))
        self.reject(lambda request: request["paths"][0].pop("filecaps"))
        self.reject(lambda request: request["paths"][0].update(mode=True))
        self.reject(lambda request: request["paths"][0].update(mode=0o4755))
        self.reject(lambda request: request["paths"][0].update(mode=-1))
        self.reject(lambda request: request["paths"][0].update(uid=1), "uid")
        self.reject(lambda request: request["paths"][0].update(gid=False), "gid")
        self.reject(lambda request: request["paths"][0].update(type="device"))
        self.reject(lambda request: request["paths"][0].update(type=["directory"]))

    def test_symlinks_have_mode_0777(self) -> None:
        self.reject(lambda request: self.record(request, "usr/bin/snapctl").update(mode=0o755))

    def test_capabilities_only_on_snap_confine(self) -> None:
        self.reject(lambda request: request["paths"][0].update(filecaps=producer.FILECAPS),
                    "capabilities")
        self.reject(lambda request: self.record(request, producer.DAEMON).update(
            filecaps=producer.FILECAPS), "capabilities")
        self.reject(lambda request: self.record(request, producer.CONFINE).update(
            filecaps="0x012c000e"), "capabilities")
        self.reject(lambda request: self.record(request, producer.CONFINE).update(filecaps=None),
                    "capabilities")

    def test_required_executables(self) -> None:
        for path in (producer.DAEMON, producer.CONFINE):
            with self.subTest(path=path):
                self.reject(lambda request, p=path: request["paths"].remove(self.record(request, p)))
                self.reject(lambda request, p=path: self.record(request, p).update(mode=0o700))
                self.reject(lambda request, p=path: self.record(request, p).update(mode=0o775))

    def test_excluded_paths_are_rejected(self) -> None:
        for path in ("usr/share/doc/snapd-selinux/snappy.pp.bz2", "usr/share/rpm",
                     producer.RELEASE_PATH):
            with self.subTest(path=path):
                def add(request, p=path):
                    request["paths"].append(
                        {"path": p, "type": "file", "mode": 0o644, "uid": 0, "gid": 0,
                         "filecaps": None})
                    request["paths"].sort(key=lambda record: record["path"])
                self.reject(add, "excluded|parent")

    def test_path_limit(self) -> None:
        self.reject(lambda request: request.update(paths=request["paths"] * 100001))


class CanonicalJsonTest(unittest.TestCase):
    def test_round_trip_is_canonical(self) -> None:
        raw = producer.canonical_json(valid_request())
        self.assertTrue(raw.endswith(b"}\n"))
        self.assertEqual(producer.parse_request(raw), valid_request())
        self.assertEqual(producer.canonical_json(producer.parse_request(raw)), raw)

    def test_non_canonical_duplicate_and_invalid_documents_rejected(self) -> None:
        raw = producer.canonical_json(valid_request())
        pretty = json.dumps(valid_request(), indent=2).encode()
        for value in (pretty, raw + b"\n", raw[:-2], b"", b"\xff", b"[]", b"NaN",
                      raw.replace(b'"version":1', b'"version":1,"version":1', 1)):
            with self.subTest(value=value[:40]), self.assertRaises(ValueError):
                producer.parse_request(value)

    def test_unsorted_keys_are_not_canonical(self) -> None:
        request = valid_request()
        text = json.dumps(request, separators=(",", ":")) + "\n"
        with self.assertRaises(ValueError):
            producer.parse_request(text)

    def test_nan_cannot_be_emitted(self) -> None:
        with self.assertRaises(ValueError):
            producer.canonical_json({"value": float("nan")})


class PolicyBytesTest(unittest.TestCase):
    def test_policy_digests_cover_both_representations(self) -> None:
        policy = b"synthetic policy"
        compressed = bz2.compress(policy)
        self.assertEqual(
            producer.policy_metadata(compressed),
            {
                "bz2_sha256": hashlib.sha256(compressed).hexdigest(),
                "bz2_size": len(compressed),
                "pp_sha256": hashlib.sha256(policy).hexdigest(),
                "pp_size": len(policy),
            },
        )

    def test_reject_corrupt_truncated_concatenated_and_empty_streams(self) -> None:
        valid = bz2.compress(b"synthetic")
        for value in (b"not bzip2", valid[:-1], valid + b"junk", valid + valid, b"",
                      bz2.compress(b""), valid[:4] + bytes([valid[4] ^ 255]) + valid[5:]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                producer.policy_metadata(value)

    def test_reject_wrong_types_and_limits(self) -> None:
        for value in (None, "text", bytearray(b"x")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                producer.policy_metadata(value)
        for limit in (0, -1, True, 1.5):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                producer.policy_metadata(bz2.compress(b"x"), max_size=limit)

    def test_reject_decompressed_size_over_limit(self) -> None:
        with self.assertRaises(ValueError):
            producer.policy_metadata(bz2.compress(b"12345"), max_size=4)
        self.assertEqual(producer.policy_metadata(bz2.compress(b"1234"), max_size=4)["pp_size"], 4)

    def test_eight_mebibyte_limit_and_decompression_bomb(self) -> None:
        limit = 8 * 1024 * 1024
        self.assertEqual(producer.policy_metadata(bz2.compress(b"A" * limit))["pp_size"], limit)
        with self.assertRaises(ValueError):
            producer.policy_metadata(bz2.compress(b"A" * (limit + 1)))
        with self.assertRaises(ValueError):
            producer.policy_metadata(bz2.compress(b"\0" * (24 * 1024 * 1024)))

    def test_reject_oversized_compressed_input(self) -> None:
        with self.assertRaises(ValueError):
            producer.policy_metadata(bytes(9 * 1024 * 1024))


class PathMaskTest(unittest.TestCase):
    def test_masks_rpm_database_and_descendants_only(self) -> None:
        for path in ("usr/share/rpm", "usr/share/rpm/macros"):
            with self.subTest(path=path):
                self.assertTrue(producer.masked_path(path))
        for path in ("usr/share", "usr/share/rpms", "usr/lib/rpm/macros", "usr/lib/sysimage/rpm"):
            with self.subTest(path=path):
                self.assertFalse(producer.masked_path(path))


class AssembleTest(unittest.TestCase):
    def paths(self, assembly) -> dict:
        return {entry.path: entry for entry in assembly.entries}

    def test_tree_contents_and_generated_release(self) -> None:
        entries = self.paths(assembled())
        self.assertEqual(
            list(entries),
            sorted(entries),
        )
        self.assertEqual(
            sorted(entries),
            [
                "usr", "usr/bin", "usr/bin/snap", "usr/bin/snapctl", "usr/lib",
                "usr/lib/extension-release.d",
                "usr/lib/extension-release.d/extension-release.luminusos-snapd",
                "usr/lib/systemd", "usr/lib/systemd/system",
                "usr/lib/systemd/system/snapd.service", "usr/libexec",
                "usr/libexec/snapd", "usr/libexec/snapd/snap-confine",
                "usr/libexec/snapd/snapctl", "usr/libexec/snapd/snapd",
                "usr/share", "usr/share/doc", "usr/share/doc/snapd-selinux",
                "usr/share/doc/snapd-selinux/README",
            ],
        )
        generated = entries[producer.RELEASE_PATH]
        self.assertEqual(generated.content, b"ID=fedora\nVERSION_ID=45\n")
        self.assertEqual((generated.mode, generated.uid, generated.gid), (0o644, 0, 0))
        self.assertEqual(entries[producer.RELEASE_PARENT].kind, "directory")
        self.assertEqual(assembled().policy, fx.POLICY_BZ2)

    def test_policy_rpm_database_and_non_usr_paths_are_excluded(self) -> None:
        names = set(self.paths(assembled()))
        self.assertFalse([name for name in names if name.endswith("snappy.pp.bz2")])
        self.assertFalse([name for name in names if producer.masked_path(name)])
        self.assertFalse([name for name in names if not name.startswith("usr")])
        self.assertNotIn("usr/share/selinux", names)

    def test_executables_are_root_0755_and_only_confine_has_capabilities(self) -> None:
        entries = self.paths(assembled())
        for path in (producer.DAEMON, producer.CONFINE):
            entry = entries[path]
            self.assertEqual((entry.kind, entry.mode, entry.uid, entry.gid), ("file", 0o755, 0, 0))
        capable = [entry.path for entry in entries.values() if entry.filecaps is not None]
        self.assertEqual(capable, [producer.CONFINE])
        self.assertEqual(entries[producer.CONFINE].filecaps, "0x012c000f")

    def test_synthesised_parents_are_canonical_directories(self) -> None:
        entries = self.paths(assembled())
        for path in ("usr/lib", "usr/lib/systemd", "usr/share", "usr/bin"):
            entry = entries[path]
            self.assertEqual((entry.kind, entry.mode, entry.uid, entry.gid), ("directory", 0o755, 0, 0))

    def test_owned_directory_attributes_are_preserved(self) -> None:
        tree = fx.payloads()
        tree["snapd"].append(fx.item("/usr/share/private", "directory", 0o700))
        self.assertEqual(self.paths(assembled(tree))["usr/share/private"].mode, 0o700)

    def test_identical_directories_may_be_shared(self) -> None:
        tree = fx.payloads()
        tree["snapd"].append(fx.item("/usr/libexec/snapd", "directory", 0o755))
        assembled(tree)
        tree["snapd"].append(fx.item("/usr/libexec/snapd", "directory", 0o700))
        with self.assertRaises(ValueError):
            assembled(tree)

    def test_rejected_inputs(self) -> None:
        def mutate_confine_missing(tree):
            tree["snap-confine"] = [e for e in tree["snap-confine"] if "snap-confine" not in e.path]

        def mutate_daemon_missing(tree):
            tree["snapd"] = [e for e in tree["snapd"] if not e.path.endswith("/snapd/snapd")]

        cases = {
            "duplicate file": lambda t: t["snapd"].append(fx.item("/usr/bin/snap", content=b"x")),
            "non-root owner": lambda t: t["snapd"].append(
                fx.item("/usr/bin/x", user="snap")),
            "non-root group": lambda t: t["snapd"].append(
                fx.item("/usr/bin/x", group="wheel")),
            "setuid file": lambda t: t["snapd"].append(fx.item("/usr/bin/x", perm=0o4755)),
            "setgid file": lambda t: t["snapd"].append(fx.item("/usr/bin/x", perm=0o2755)),
            "sticky directory": lambda t: t["snapd"].append(
                fx.item("/usr/tmp", "directory", 0o1777)),
            "symlink parent": lambda t: t["snapd"].append(fx.item("/usr/bin/snapctl/x")),
            "release parent owned": lambda t: t["snapd"].append(
                fx.item("/usr/lib/extension-release.d", "directory", 0o755)),
            "release file owned": lambda t: t["snapd"].append(
                fx.item("/usr/lib/extension-release.d/extension-release.luminusos-snapd")),
            "missing confine": mutate_confine_missing,
            "missing daemon": mutate_daemon_missing,
            "daemon is a symlink": lambda t: t["snapd"].__setitem__(
                2, fx.item("/usr/libexec/snapd/snapd", "symlink", target="x")),
            "second policy": lambda t: t["snapd"].append(
                fx.item("/usr/share/selinux/packages/snappy.pp.bz2", content=fx.POLICY_BZ2)),
            "two policies in the selinux rpm": lambda t: t["snapd-selinux"].append(
                fx.item("/usr/share/selinux/packages/targeted/snappy.pp.bz2", content=fx.POLICY_BZ2)),
            "no policy": lambda t: t["snapd-selinux"].pop(0),
            "policy in wrong rpm": lambda t: (
                t["snapd"].append(t["snapd-selinux"].pop(0))),
            "policy in wrong directory": lambda t: t["snapd-selinux"].__setitem__(
                0, fx.item("/usr/share/other/snappy.pp.bz2", content=fx.POLICY_BZ2)),
            "policy is a symlink": lambda t: t["snapd-selinux"].__setitem__(
                0, fx.item("/usr/share/selinux/packages/snappy.pp.bz2", "symlink", target="x")),
            "corrupt policy": lambda t: t["snapd-selinux"].__setitem__(
                0, fx.item("/usr/share/selinux/packages/snappy.pp.bz2", content=b"BZh9junk")),
            "unsupported component": lambda t: t["snapd"].append(fx.item("/usr/bin/a b")),
            "dot-dot": lambda t: t["snapd"].append(fx.item("/usr/bin/../x")),
            "relative path": lambda t: t["snapd"].append(fx.item("usr/bin/x")),
            "empty component": lambda t: t["snapd"].append(fx.item("/usr//x")),
        }
        for label, mutate in cases.items():
            with self.subTest(label):
                tree = fx.payloads()
                mutate(tree)
                with self.assertRaises(ValueError):
                    assembled(tree)

    def test_unusable_os_release_is_rejected(self) -> None:
        for content in (b"ID=fedora\nVERSION_ID=44\n", b"ID=other\nVERSION_ID=45\n", b"garbage",
                        b"ID=fedora\nVERSION_ID=45\nSYSEXT_LEVEL=\"a b\"\n"):
            with self.subTest(content=content), self.assertRaises(ValueError):
                assembled(os_release=content)

    def test_sysext_level_selects_the_compatibility_key(self) -> None:
        tree = assembled(os_release=b"ID=fedora\nVERSION_ID=45\nSYSEXT_LEVEL=45.20261210.2\n")
        generated = self.paths(tree)[producer.RELEASE_PATH]
        self.assertEqual(generated.content, b"ID=fedora\nSYSEXT_LEVEL=45.20261210.2\n")


class RequestDocumentTest(unittest.TestCase):
    def test_document_fields_and_hashes(self) -> None:
        request = valid_request()
        self.assertEqual(set(request), set(producer.REQUEST_FIELDS))
        self.assertEqual(request["version"], 1)
        self.assertEqual(request["os_release_sha256"], hashlib.sha256(fx.OS_RELEASE).hexdigest())
        self.assertEqual(request["policy_sha256"], hashlib.sha256(fx.POLICY_BZ2).hexdigest())
        self.assertEqual(
            request["rpms"],
            {name: hashlib.sha256(blob).hexdigest() for name, blob in fx.BLOBS.items()},
        )
        self.assertEqual(request["generated"], [producer.RELEASE_PATH])

    def test_paths_have_usr_parents_and_an_absent_release_parent(self) -> None:
        request = valid_request()
        records = {item["path"]: item for item in request["paths"]}
        self.assertEqual([item["path"] for item in request["paths"]], sorted(records))
        self.assertEqual(
            records[producer.RELEASE_PARENT],
            {"path": producer.RELEASE_PARENT, "type": "absent", "mode": None, "uid": None,
             "gid": None, "filecaps": None},
        )
        self.assertNotIn(producer.RELEASE_PATH, records)
        self.assertTrue(all(path == "usr" or path.startswith("usr/") for path in records))
        self.assertEqual(records["usr"]["type"], "directory")
        self.assertNotIn("xattrs", records["usr"])
        self.assertEqual(
            [path for path, item in records.items() if item["filecaps"]], [producer.CONFINE]
        )


class MeasurementRequestTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.inputs = fx.write_inputs(Path(self.temporary.name))
        self.backend = fx.FakeRpm()
        self.services = producer.Services(rpm=self.backend, os_release=self.inputs["os_release"])

    def run_cli(self, *extra: str, base: str = "/", services=None):
        out, err = io.BytesIO(), io.BytesIO()
        arguments = [
            "measurement-request", "--base", base, "--fedora-key", self.inputs["key"],
            *fx.rpm_arguments(self.inputs["rpms"]), *extra,
        ]
        status = producer.main(arguments, services=services or self.services,
                               stdout=out, stderr=err)
        return status, out.getvalue(), err.getvalue()

    def test_happy_path_emits_validated_canonical_request(self) -> None:
        status, out, err = self.run_cli()
        self.assertEqual((status, err), (0, b""))
        request = producer.parse_request(out)
        self.assertEqual(request, valid_request())
        self.assertEqual(out, producer.canonical_json(valid_request()))
        self.assertEqual([call[0] for call in self.backend.calls],
                         ["authenticate", "payload", "payload", "payload"])

    def test_output_is_independent_of_rpm_argument_order(self) -> None:
        reversed_rpms = [
            argument
            for name in reversed(producer.RPM_NAMES)
            for argument in ("--rpm", self.inputs["rpms"][name])
        ]
        arguments = [
            "measurement-request", "--base", "/", "--fedora-key", self.inputs["key"],
            *reversed_rpms,
        ]
        out = io.BytesIO()
        status = producer.main(arguments, services=self.services, stdout=out, stderr=io.BytesIO())
        self.assertEqual(status, 0)
        self.assertEqual(out.getvalue(), producer.canonical_json(valid_request()))

    def test_root_option_is_refused_without_touching_inputs(self) -> None:
        for extra in (["--root", "/mnt/target"], ["--root=/mnt/target"], ["--root", "/"]):
            with self.subTest(extra=extra):
                self.backend.calls.clear()
                status, out, err = self.run_cli(*extra)
                self.assertEqual((status, out), (2, b""))
                self.assertIn(b"--root", err)
                self.assertEqual(self.backend.calls, [])

    def test_base_other_than_slash_is_refused(self) -> None:
        for base in ("/mnt/target", "//", "/.", "", "relative", "/ "):
            with self.subTest(base=base):
                status, out, err = self.run_cli(base=base)
                self.assertEqual((status, out), (1, b""))
                self.assertIn(b"--base /", err)
                self.assertEqual(self.backend.calls, [])

    def test_abbreviated_and_unknown_options_are_refused(self) -> None:
        for extra in (["--ro", "/x"], ["--bogus"]):
            status, out, _ = self.run_cli(*extra)
            self.assertEqual((status, out), (2, b""))

    def test_requires_exactly_three_rpms_and_a_subcommand(self) -> None:
        err = io.BytesIO()
        for arguments in (
            [],
            ["measurement-request", "--base", "/", "--fedora-key", self.inputs["key"],
             "--rpm", self.inputs["rpms"]["snapd"]],
            ["measurement-request", "--base", "/", "--fedora-key", self.inputs["key"]],
            ["measurement-request", "--fedora-key", self.inputs["key"]],
            ["unknown"],
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(
                    producer.main(arguments, services=self.services, stdout=io.BytesIO(), stderr=err), 2
                )

    def test_rpm_database_is_masked_in_the_request(self) -> None:
        status, out, _ = self.run_cli()
        self.assertEqual(status, 0)
        paths = [item["path"] for item in json.loads(out)["paths"]]
        self.assertFalse([path for path in paths if producer.masked_path(path)])
        self.assertIn("usr/share", paths)

    def test_authentication_failure_emits_nothing(self) -> None:
        self.services.rpm = fx.FakeRpm(key=b"another key")
        status, out, err = self.run_cli()
        self.assertEqual((status, out), (1, b""))
        self.assertIn(b"authentication", err)

    def test_wrong_nevra_is_refused(self) -> None:
        nevras = dict(producer.RPM_NEVRAS, snapd="snapd-0:2.78.0-0.fc45.x86_64")
        self.services.rpm = fx.FakeRpm(nevras=nevras)
        status, out, err = self.run_cli()
        self.assertEqual((status, out), (1, b""))
        self.assertIn(b"NEVRA", err)

    def test_rpm_set_must_be_the_trio(self) -> None:
        duplicate = self.inputs["rpms"]["snapd"]
        arguments = [
            "measurement-request", "--base", "/", "--fedora-key", self.inputs["key"],
            "--rpm", duplicate, "--rpm", duplicate, "--rpm", self.inputs["rpms"]["snapd-selinux"],
        ]
        out = io.BytesIO()
        self.assertEqual(
            producer.main(arguments, services=self.services, stdout=out, stderr=io.BytesIO()), 1
        )
        self.assertEqual(out.getvalue(), b"")

    def test_symlinked_and_special_inputs_are_refused(self) -> None:
        directory = Path(self.temporary.name)
        link = directory / "link.rpm"
        link.symlink_to(self.inputs["rpms"]["snapd"])
        self.inputs["rpms"]["snapd"] = str(link)
        status, out, _ = self.run_cli()
        self.assertEqual((status, out), (1, b""))
        for special in (directory, "/dev/null"):
            self.inputs["key"] = str(special)
            status, out, _ = self.run_cli()
            self.assertEqual((status, out), (1, b""))

    def test_missing_input_and_unusable_os_release_are_refused(self) -> None:
        self.inputs["os_release"].write_bytes(b"ID=fedora\nVERSION_ID=44\n")
        status, out, _ = self.run_cli()
        self.assertEqual((status, out), (1, b""))
        self.inputs["os_release"].unlink()
        status, out, _ = self.run_cli()
        self.assertEqual((status, out), (1, b""))

    def test_os_release_symlink_is_followed(self) -> None:
        target = self.inputs["os_release"]
        link = Path(self.temporary.name) / "etc-os-release"
        link.symlink_to(target)
        self.services.os_release = link
        self.assertEqual(self.run_cli()[0], 0)

    def test_default_base_is_the_host_etc_os_release(self) -> None:
        self.assertEqual(producer.Services(rpm=self.backend).os_release, Path("/etc/os-release"))


if __name__ == "__main__":
    unittest.main()
