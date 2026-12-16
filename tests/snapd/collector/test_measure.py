import contextlib
import copy
import dataclasses
import errno
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import types
import unittest
import unittest.mock
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent
WORK = ROOT.parent
PRODUCER_ROOT = WORK.parents[1] / "extensions/snapd"
HOST_REQUEST = WORK / "vm/host_request.py"
PYTHON = sys.executable
CLEAN_ENV = ["PATH=/usr/bin:/bin", "LC_ALL=C", "PYTHONDONTWRITEBYTECODE=1"]


def load(name: str, path: Path) -> types.ModuleType:
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


measure = load("collector_measure_under_test", ROOT / "measure.py")
cli = load("collector_cli_under_test", ROOT / "cli.py")
fx = load("snapd_fixtures", PRODUCER_ROOT / "tests/snapd_fixtures.py")
producer = fx.producer
image = fx.image

SELINUX_BIN = "system_u:object_r:bin_t:s0"
SELINUX_CONFINE = "system_u:object_r:snappy_exec_t:s0"
SELINUX_DIR = "system_u:object_r:usr_t:s0"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_request() -> tuple[bytes, dict, dict]:
    with tempfile.TemporaryDirectory() as name:
        inputs = fx.write_inputs(Path(name))
        services = producer.Services(rpm=fx.FakeRpm(), os_release=inputs["os_release"])
        data = producer.measurement_request(
            services, base="/", key_path=inputs["key"],
            rpm_paths=[inputs["rpms"][item] for item in producer.RPM_NAMES],
        )
    return data, json.loads(data), producer.assemble(fx.payloads(), fx.OS_RELEASE)


REQUEST, DOCUMENT, ASSEMBLY = build_request()


def context_for(path: str, kind: str) -> str:
    if path.lstrip("/") == measure.CONFINE:
        return SELINUX_CONFINE
    return SELINUX_DIR if kind == "directory" else SELINUX_BIN


class FakeBackend:
    def __init__(self, *, present=(), invalid=(), contexts=None, valid=None) -> None:
        self.present = set(present)
        self.invalid = set(invalid)
        self.contexts = contexts
        self.valid = valid
        self.predictions: list[tuple[str, list[str]]] = []
        self.checks: list[str] = []
        self.probes: list[tuple[str, str]] = []

    def predict(self, kind, paths):
        self.predictions.append((kind, list(paths)))
        if self.contexts is not None:
            return self.contexts(kind, paths)
        return [context_for(path, kind) for path in paths]

    def is_valid(self, context):
        self.checks.append(context)
        if self.valid is not None:
            return self.valid(context)
        return context not in self.invalid

    def exists(self, root, path):
        self.probes.append((root, path))
        return path in self.present


class TemporaryCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        os.chmod(self.directory, 0o700)

    def write(self, name: str, data: bytes) -> Path:
        path = self.directory / name
        path.write_bytes(data)
        return path


def outcome(function, value):
    try:
        return "ok", function(value)
    except ValueError as exc:
        return "error", str(exc)


JUNK = [None, True, False, 0, 1, -1, 2, 0o1000, 493, 1.0, 1.5, "", "x", "0" * 64,
        "A" * 64, "0" * 63, [], ["x"], {}, {"a": 1}, 10**30]
ODD_PATHS = [
    "usr/../x", "usr/./x", "usr//x", "/usr", "usr/", "usr/x y", "usr/\u00e9",
    "usr/" + "a" * 256, "usr/" + "a" * 255, "etc/x", "", "usr/share/rpm", "usr/share/rpm/x",
    "usr/share/selinux/packages/snappy.pp.bz2", measure.RELEASE_PATH, measure.RELEASE_PARENT,
    "usr\n", "usr/x\n", "usr/bin/snap", "usr/bin",
]
FIELD_VALUES = {
    "type": ["directory", "file", "symlink", "absent", "Dir", ""],
    "mode": [0o777, 0o1000, -1, 0o4755, True, 0o755, 0o644],
    "filecaps": ["0x012c000f", "0x012c000e", "0x012C000F", None],
    "uid": [1, "0", None, False, 0],
    "gid": [1, "0", None, False, 0],
}


def mutations(document):
    def fresh():
        return copy.deepcopy(document)

    for key in document:
        mutated = fresh()
        del mutated[key]
        yield f"delete {key}", mutated
        for junk in JUNK:
            mutated = fresh()
            mutated[key] = junk
            yield f"{key}={junk!r}", mutated
    mutated = fresh()
    mutated["extra"] = 1
    yield "extra top key", mutated
    for name in document["rpms"]:
        mutated = fresh()
        del mutated["rpms"][name]
        yield f"delete rpm {name}", mutated
        for junk in JUNK:
            mutated = fresh()
            mutated["rpms"][name] = junk
            yield f"rpm {name}={junk!r}", mutated
    mutated = fresh()
    mutated["rpms"]["extra"] = "0" * 64
    yield "extra rpm", mutated
    for value in ([], ["usr"], [measure.RELEASE_PATH, measure.RELEASE_PATH], None, "x",
                  [measure.RELEASE_PATH + "x"], [measure.RELEASE_PARENT]):
        mutated = fresh()
        mutated["generated"] = value
        yield f"generated={value!r}", mutated
    count = len(document["paths"])
    for index in range(count):
        mutated = fresh()
        del mutated["paths"][index]
        yield f"delete record {index}", mutated
        mutated = fresh()
        mutated["paths"].insert(index, copy.deepcopy(mutated["paths"][index]))
        yield f"duplicate record {index}", mutated
        if index + 1 < count:
            mutated = fresh()
            mutated["paths"][index], mutated["paths"][index + 1] = (
                mutated["paths"][index + 1], mutated["paths"][index])
            yield f"swap record {index}", mutated
        for field in document["paths"][index]:
            mutated = fresh()
            del mutated["paths"][index][field]
            yield f"delete {field} {index}", mutated
            for junk in JUNK + FIELD_VALUES.get(field, []):
                mutated = fresh()
                mutated["paths"][index][field] = junk
                yield f"{field}={junk!r} {index}", mutated
        mutated = fresh()
        mutated["paths"][index]["extra"] = 0
        yield f"extra field {index}", mutated
        for odd in ODD_PATHS:
            mutated = fresh()
            mutated["paths"][index]["path"] = odd
            yield f"path={odd!r} {index}", mutated
    for value in (None, [], {}, "x", [1]):
        mutated = fresh()
        mutated["paths"] = value
        yield f"paths={value!r}", mutated


class ContractParityTest(unittest.TestCase):
    def test_constants_match_the_producer(self) -> None:
        for name in ("RPM_NAMES", "RELEASE_PARENT", "RELEASE_PATH", "DAEMON", "CONFINE",
                     "FILECAPS", "POLICY_NAME", "MAX_PATHS", "REQUEST_FIELDS", "RECORD_FIELDS"):
            with self.subTest(name):
                self.assertEqual(getattr(measure, name), getattr(producer, name))
        self.assertEqual(measure.HASH.pattern, producer.HASH.pattern)
        self.assertEqual(measure.PATH_PART.pattern, producer.PATH_PART.pattern)
        self.assertEqual(measure.SELINUX_CONTEXT.pattern, image._SELINUX.pattern)
        self.assertEqual(measure.MAX_LABELS, producer.MAX_SMALL_INPUT)

    def test_canonical_json_matches_the_producer(self) -> None:
        for value in (DOCUMENT, {"b": [1, "\u00e9"], "a": None}, [], {}):
            self.assertEqual(measure.canonical_json(value), producer.canonical_json(value))
        for value in (float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                measure.canonical_json(value)

    def test_the_fixture_request_is_accepted_by_both(self) -> None:
        self.assertIsNone(measure.validate_request_schema(DOCUMENT))
        self.assertIsNone(producer.validate_request_schema(DOCUMENT))
        self.assertEqual(measure.parse(REQUEST), producer.parse_request(REQUEST))
        self.assertEqual(measure.parse(REQUEST.decode()), DOCUMENT)
        self.assertEqual(measure.parse_request(REQUEST), DOCUMENT)

    def test_schema_verdicts_and_messages_are_identical_for_every_mutation(self) -> None:
        mismatches = []
        verdicts = {"ok": 0, "error": 0}
        for label, mutated in mutations(DOCUMENT):
            ours = outcome(measure.validate_request_schema, mutated)
            theirs = outcome(producer.validate_request_schema, mutated)
            verdicts[theirs[0]] += 1
            if ours != theirs:
                mismatches.append((label, ours, theirs))
        self.assertEqual(mismatches, [])
        self.assertGreater(verdicts["error"], 1500)
        self.assertGreater(verdicts["ok"], 5)

    def test_parse_verdicts_are_identical_for_every_mutation_and_encoding(self) -> None:
        mismatches = []
        rejected = 0
        for label, mutated in mutations(DOCUMENT):
            encodings = (
                json.dumps(mutated, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=True).encode() + b"\n",
                json.dumps(mutated, indent=1).encode(),
                json.dumps(mutated, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False).encode(),
            )
            for raw in encodings:
                for value in (raw, raw.decode()):
                    ours = outcome(measure.parse, value)
                    theirs = outcome(producer.parse_request, value)
                    rejected += theirs[0] == "error"
                    if ours != theirs:
                        mismatches.append((label, ours, theirs))
        self.assertEqual(mismatches, [])
        self.assertGreater(rejected, 4000)

    def test_hostile_raw_inputs_are_rejected_by_both(self) -> None:
        text = REQUEST.decode()
        document = json.loads(text)
        cases = {
            "duplicate top key": text.replace('"version":1', '"version":1,"version":1'),
            "duplicate nested key": text.replace('"mode":493', '"mode":493,"mode":493', 1),
            "NaN": text.replace('"version":1', '"version":NaN'),
            "Infinity": text.replace('"version":1', '"version":Infinity'),
            "-Infinity": text.replace('"version":1', '"version":-Infinity'),
            "float version": text.replace('"version":1', '"version":1.0'),
            "exponent version": text.replace('"version":1', '"version":1e0'),
            "bool version": text.replace('"version":1', '"version":true'),
            "leading zero": text.replace('"version":1', '"version":01'),
            "escaped key": text.replace('"paths"', '"p\\u0061ths"'),
            "escaped path": text.replace('"usr"', '"\\u0075sr"', 1),
            "raw non-ascii": text.replace('"usr"', '"us\u00e9"', 1),
            "no trailing newline": text.rstrip("\n"),
            "double newline": text + "\n",
            "crlf": text.replace("\n", "\r\n"),
            "leading space": " " + text,
            "bom": "\ufeff" + text,
            "trailing garbage": text + "x",
            "second document": text + text,
            "pretty": json.dumps(document, indent=2) + "\n",
            "unsorted": json.dumps(dict(reversed(document.items())), separators=(",", ":")) + "\n",
            "spaced": json.dumps(document, sort_keys=True) + "\n",
            "empty": "",
            "whitespace": " \n",
            "array": "[]\n",
            "string": '"x"\n',
            "null": "null\n",
            "truncated": text[:-5],
            "deep nesting": "[" * 200_000,
            "huge integer": text.replace('"version":1', '"version":' + "9" * 5000),
            "nul in path": text.replace('"usr"', '"us\\u0000r"', 1),
            "invalid escape": text.replace('"usr"', '"us\\qr"', 1),
        }
        for label, value in cases.items():
            self.assertNotEqual(value, text, label)
            for variant in (value, value.encode()):
                with self.subTest(label, variant=type(variant).__name__):
                    ours = outcome(measure.parse, variant)
                    theirs = outcome(producer.parse_request, variant)
                    self.assertEqual(ours[0], "error")
                    self.assertEqual(theirs[0], "error")
        for raw in (b"\xff\xfe", REQUEST[:-1] + b"\xff", b"\xc0\xaf"):
            with self.subTest(raw):
                self.assertEqual(outcome(measure.parse, raw), outcome(producer.parse_request, raw))
                self.assertEqual(outcome(measure.parse, raw)[0], "error")
        for bad in (None, 5, 1.5, [], {}, bytearray(REQUEST), memoryview(REQUEST)):
            with self.subTest(type(bad).__name__), self.assertRaises(ValueError):
                measure.parse(bad)
        with self.assertRaises(ValueError):
            measure.parse("\ud800")

    def test_maximum_paths_are_enforced_before_inspection(self) -> None:
        mutated = copy.deepcopy(DOCUMENT)
        mutated["paths"] = [mutated["paths"][0]] * (measure.MAX_PATHS + 1)
        for function in (measure.validate_request_schema, producer.validate_request_schema):
            with self.assertRaisesRegex(ValueError, "invalid paths"):
                function(mutated)

    def test_validate_matches_the_schema_and_rejects_non_documents(self) -> None:
        self.assertIsNone(measure.validate(DOCUMENT))
        for value in (None, [], "x", 1, {}, dict(DOCUMENT, extra=1)):
            with self.subTest(repr(value)[:30]), self.assertRaises(ValueError):
                measure.validate(value)

    def test_selinux_context_validation_matches_the_producer(self) -> None:
        values = ["u:r:t:s0:c1-s2:c0.c3", "u:r:t:s1-s0", "u:r:t:s0:c3.c1",
                  "u:r:t:s0:c2,c2", "u:r:t:s0:c2-s1:c1", "u:r:t:s00",
                  SELINUX_BIN, SELINUX_CONFINE, "u:r:t:s0-s15:c0.c1023", "u:r:t:s0:c1,c2",
                  "a b", SELINUX_BIN + "\n", "", "u:r:t", "U:r:t:s0", "u:r:t:s0:", "u:r:t:s100",
                  "u:r:t:s0\u00e9", "u:r:" + "t" * 300 + ":s0", None, 5, b"u:r:t:s0", ["x"]]
        for value in values:
            with self.subTest(repr(value)[:40]):
                try:
                    theirs = ("ok", image.validate_selinux_context(value))
                except ValueError:
                    theirs = ("error", None)
                try:
                    ours = ("ok", measure.validate_selinux_context(value))
                except ValueError:
                    ours = ("error", None)
                self.assertEqual(ours, theirs)


class LabelMapTest(unittest.TestCase):
    def labels(self) -> dict[str, str]:
        return {path: context_for(path, "file") for path in measure.labelled_paths(DOCUMENT)}

    def test_labelled_paths_exclude_absent_and_generated_paths(self) -> None:
        paths = measure.labelled_paths(DOCUMENT)
        self.assertNotIn(measure.RELEASE_PARENT, paths)
        self.assertNotIn(measure.RELEASE_PATH, paths)
        self.assertEqual(paths, sorted(paths))
        self.assertEqual(len(paths), len(DOCUMENT["paths"]) - 1)

    def test_a_complete_map_is_accepted_and_round_trips_canonically(self) -> None:
        labels = self.labels()
        measure.validate_labels(DOCUMENT, labels)
        raw = measure.labels_document(labels)
        self.assertEqual(raw, producer.canonical_json(labels))
        self.assertEqual(measure.parse_labels(raw, DOCUMENT), labels)
        self.assertEqual(measure.parse_labels(raw.decode()), labels)

    def test_invalid_maps_are_refused(self) -> None:
        good = self.labels()
        some = next(iter(good))
        cases = {
            "unknown path": dict(good, **{"usr/nope": SELINUX_BIN}),
            "generated path": dict(good, **{measure.RELEASE_PATH: SELINUX_BIN}),
            "absent path": dict(good, **{measure.RELEASE_PARENT: SELINUX_BIN}),
            "policy path": dict(good, **{"usr/share/selinux/packages/snappy.pp.bz2": SELINUX_BIN}),
            "missing path": {key: value for key, value in good.items() if key != some},
            "empty": {},
            "bad context": dict(good, **{some: "a b"}),
            "newline context": dict(good, **{some: SELINUX_BIN + "\n"}),
            "non-string context": dict(good, **{some: 5}),
            "non-string key": {**good, 5: SELINUX_BIN},
            "list": list(good),
            "none": None,
        }
        for label, labels in cases.items():
            with self.subTest(label), self.assertRaises(ValueError):
                measure.validate_labels(DOCUMENT, labels)

    def test_parse_labels_rejects_non_canonical_and_hostile_text(self) -> None:
        labels = self.labels()
        canonical = measure.labels_document(labels).decode()
        pairs = list(labels.items())
        cases = {
            "duplicate": f'{{"usr":"{SELINUX_DIR}","usr":"{SELINUX_DIR}"}}\n',
            "NaN": '{"usr":NaN}\n',
            "pretty": json.dumps(labels, indent=1) + "\n",
            "unsorted": json.dumps(dict(reversed(pairs)), separators=(",", ":")) + "\n",
            "no newline": canonical.rstrip("\n"),
            "array": "[]\n",
            "bad context": '{"usr":"a b"}\n',
            "number": '{"usr":1}\n',
            "garbage": "x",
            "empty": "",
        }
        for label, text in cases.items():
            for value in (text, text.encode()):
                with self.subTest(label), self.assertRaises(ValueError):
                    measure.parse_labels(value, DOCUMENT)
        with self.assertRaises(ValueError):
            measure.parse_labels(b"\xff")
        with self.assertRaises(ValueError):
            measure.parse_labels(canonical.replace("usr", "usr", 1).encode(),
                                 dict(DOCUMENT, version=2))

    def test_oversized_maps_are_refused(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        names = [f"usr/zz/{index:05d}{'x' * 200}" for index in range(6000)]
        document["paths"].append({"path": "usr/zz", "type": "directory", "mode": 0o755,
                                  "uid": 0, "gid": 0, "filecaps": None})
        document["paths"].extend(
            {"path": name, "type": "file", "mode": 0o644, "uid": 0, "gid": 0, "filecaps": None}
            for name in names)
        document["paths"].sort(key=lambda item: item["path"])
        measure.validate_request_schema(document)
        labels = {path: SELINUX_BIN for path in measure.labelled_paths(document)}
        self.assertGreater(len(measure.labels_document(labels)), measure.MAX_LABELS)
        with self.assertRaisesRegex(ValueError, "too large"):
            measure.validate_labels(document, labels)
        with self.assertRaisesRegex(ValueError, "too large"):
            measure.RealLab(FakeBackend()).measure(document)
        with self.assertRaisesRegex(ValueError, "too large"):
            measure.parse_labels(measure.labels_document(labels))


class RealLabTest(TemporaryCase):
    def test_measures_every_non_absent_path_with_the_expected_queries(self) -> None:
        backend = FakeBackend()
        labels = measure.RealLab(backend).measure(DOCUMENT)
        self.assertEqual(list(labels), measure.labelled_paths(DOCUMENT))
        self.assertEqual(labels[measure.CONFINE], SELINUX_CONFINE)
        self.assertEqual(labels["usr"], SELINUX_DIR)
        self.assertNotIn(measure.RELEASE_PARENT, labels)
        self.assertNotIn(measure.RELEASE_PATH, labels)
        self.assertEqual([kind for kind, _ in backend.predictions],
                         ["directory", "file", "symlink"])
        queried = [path for _, paths in backend.predictions for path in paths]
        self.assertEqual(sorted(queried), sorted("/" + path for path in labels))
        self.assertTrue(all(path.startswith("/usr") for path in queried))
        self.assertEqual(backend.probes, [("/", measure.RELEASE_PARENT),
                                          ("/", measure.RELEASE_PATH)])
        self.assertEqual(sorted(set(backend.checks)), sorted(set(labels.values())))
        self.assertEqual(len(backend.checks), len(set(backend.checks)))

    def test_output_is_deterministic_and_canonical(self) -> None:
        first = measure.RealLab(FakeBackend()).measure_request(REQUEST)
        second = measure.RealLab(FakeBackend()).measure_request(REQUEST.decode())
        self.assertEqual(first, second)
        self.assertEqual(first, producer.canonical_json(json.loads(first)))
        self.assertEqual(measure.parse_labels(first, DOCUMENT), json.loads(first))

    def test_output_is_accepted_by_the_producer_label_loader(self) -> None:
        raw = measure.RealLab(FakeBackend()).measure_request(REQUEST)
        path = self.write("labels.json", raw)
        loaded = producer.load_labels(str(path), ASSEMBLY.entries)
        self.assertEqual(loaded, json.loads(raw))
        entries = [dataclasses.replace(entry, selinux=loaded[entry.path])
                   if entry.path in loaded else entry for entry in ASSEMBLY.entries]
        image.validate_entries(entries)
        unlabelled = {entry.path for entry in entries if entry.selinux is None}
        self.assertEqual(unlabelled, {measure.RELEASE_PARENT, measure.RELEASE_PATH})

    def test_the_producer_build_consumes_the_measured_labels(self) -> None:
        raw = measure.RealLab(FakeBackend()).measure_request(REQUEST)
        labels = self.write("labels.json", raw)
        expected = self.write("request.json", REQUEST)
        inputs = fx.write_inputs(self.directory)
        squash = fx.FakeSquash()
        services = producer.Services(rpm=fx.FakeRpm(), squash=squash)
        output = self.directory / "out"
        producer.build(
            services, key_path=inputs["key"],
            rpm_paths=[inputs["rpms"][name] for name in producer.RPM_NAMES],
            os_release_path=str(inputs["os_release"]), output_dir=output,
            expect_request=str(expected), labels_path=str(labels),
        )
        members = {member.name: member for member, _ in squash.members()}
        self.assertEqual(set(members) - {measure.RELEASE_PARENT, measure.RELEASE_PATH},
                         set(json.loads(raw)))
        for path, context in json.loads(raw).items():
            value = members[path].pax_headers["SCHILY.xattr.security.selinux"]
            self.assertEqual(value.encode(), context.encode() + b"\0")
        self.assertNotIn("SCHILY.xattr.security.selinux",
                         members[measure.RELEASE_PATH].pax_headers)

    def test_absent_and_generated_paths_must_not_exist(self) -> None:
        for present in (measure.RELEASE_PARENT, measure.RELEASE_PATH):
            backend = FakeBackend(present={present})
            with self.subTest(present), self.assertRaisesRegex(ValueError, "must be absent"):
                measure.RealLab(backend).measure(DOCUMENT)
            self.assertEqual(backend.predictions, [])

    def test_the_laboratory_root_is_passed_to_existence_probes(self) -> None:
        backend = FakeBackend()
        measure.RealLab(backend, root="/mnt/lab").measure(DOCUMENT)
        self.assertEqual({root for root, _ in backend.probes}, {"/mnt/lab"})

    def test_invalid_roots_are_refused(self) -> None:
        for root in ("", "lab", "/a/../b", "/a/./b", "//a", "/a//b", "/a/", "/a\0b", None, 5):
            with self.subTest(root), self.assertRaises(ValueError):
                measure.RealLab(FakeBackend(), root=root)

    def test_invalid_requests_never_reach_the_backend(self) -> None:
        backend = FakeBackend()
        lab = measure.RealLab(backend)
        for label, mutated in list(mutations(DOCUMENT))[::40]:
            with self.subTest(label), contextlib.suppress(ValueError):
                lab.measure(mutated)
        for data in (REQUEST + b"\n", REQUEST.replace(b'"version":1', b'"version":2'), b"", b"{}"):
            with self.subTest(data[:10]), self.assertRaises(ValueError):
                lab.measure_request(data)
        for call in backend.predictions:
            self.assertIn(call[0], measure.KIND_MODE)

    def test_backend_contract_violations_are_refused(self) -> None:
        cases = {
            "short": lambda kind, paths: [SELINUX_BIN] * (len(paths) - 1),
            "long": lambda kind, paths: [SELINUX_BIN] * (len(paths) + 1),
            "tuple": lambda kind, paths: tuple(SELINUX_BIN for _ in paths),
            "none": lambda kind, paths: None,
            "invalid context": lambda kind, paths: ["bad context"] * len(paths),
            "non-string": lambda kind, paths: [None] * len(paths),
            "newline": lambda kind, paths: [SELINUX_BIN + "\n"] * len(paths),
        }
        for label, contexts in cases.items():
            with self.subTest(label), self.assertRaises(ValueError):
                measure.RealLab(FakeBackend(contexts=contexts)).measure(DOCUMENT)

    def test_contexts_unknown_to_the_loaded_policy_are_refused(self) -> None:
        backend = FakeBackend(invalid={SELINUX_CONFINE})
        with self.assertRaisesRegex(ValueError, "not valid in the loaded policy"):
            measure.RealLab(backend).measure(DOCUMENT)
        for verdict in (1, "yes", None, 0):
            with self.subTest(verdict), self.assertRaises(ValueError):
                measure.RealLab(FakeBackend(valid=lambda context, v=verdict: v)).measure(DOCUMENT)

    def test_backend_errors_propagate(self) -> None:
        def explode(kind, paths):
            raise measure.MeasureError("matchpathcon failed")

        with self.assertRaisesRegex(ValueError, "matchpathcon failed"):
            measure.RealLab(FakeBackend(contexts=explode)).measure(DOCUMENT)

    def test_the_default_backend_is_the_system_backend(self) -> None:
        lab = measure.RealLab()
        self.assertIsInstance(lab.backend, measure.SystemBackend)
        self.assertEqual(lab.root, "/")

    def test_real_backend_against_a_temporary_root_with_fake_tools(self) -> None:
        calls = []

        def run(argv):
            calls.append(list(argv))
            kind = argv[argv.index("-m") + 1]
            paths = argv[argv.index("-m") + 2:]
            lines = SELINUX_CONFINE if False else ""
            for path in paths:
                lines += (SELINUX_CONFINE if path == "/" + measure.CONFINE
                          else SELINUX_DIR if kind == "d" else SELINUX_BIN) + "\n"
            return 0, lines.encode(), b""

        def check(raw):
            return 0

        library = types.SimpleNamespace(security_check_context_raw=check)
        backend = measure.SystemBackend(run=run, library=library)
        labels = measure.RealLab(backend, root=str(self.directory)).measure(DOCUMENT)
        self.assertEqual(labels, measure.RealLab(FakeBackend()).measure(DOCUMENT))
        self.assertTrue(all(call[:5] == [measure.MATCHPATHCON, "-N", "-n", "-m", call[4]]
                            for call in calls))
        (self.directory / "usr/lib").mkdir(parents=True)
        (self.directory / measure.RELEASE_PARENT).mkdir()
        with self.assertRaisesRegex(ValueError, "must be absent"):
            measure.RealLab(backend, root=str(self.directory)).measure(DOCUMENT)


class SystemBackendTest(TemporaryCase):
    def predictor(self, output=b"", status=0, diagnostics=b"", error=None):
        calls = []

        def run(argv):
            calls.append(list(argv))
            if error is not None:
                raise error
            return status, output() if callable(output) else output, diagnostics

        return measure.SystemBackend(run=run), calls

    def test_predict_builds_the_exact_command_and_chunks_large_queries(self) -> None:
        total = measure.MATCH_CHUNK * 2 + 44
        paths = [f"/usr/lib/p{index}" for index in range(total)]

        def output():
            size = len(calls[-1]) - 5
            return (SELINUX_BIN + "\n").encode() * size

        backend, calls = self.predictor(output)
        contexts = backend.predict("file", paths)
        self.assertEqual(contexts, [SELINUX_BIN] * total)
        self.assertEqual([len(call) - 5 for call in calls], [128, 128, 44])
        self.assertEqual(calls[0][:6], [measure.MATCHPATHCON, "-N", "-n", "-m", "f", paths[0]])
        self.assertEqual([path for call in calls for path in call[5:]], paths)
        for kind, mode in (("directory", "d"), ("symlink", "l")):
            backend, calls = self.predictor(lambda: (SELINUX_BIN + "\n").encode())
            backend.predict(kind, ["/usr"])
            self.assertEqual(calls, [[measure.MATCHPATHCON, "-N", "-n", "-m", mode, "/usr"]])

    def test_matchpathcon_failures_are_refused(self) -> None:
        good = (SELINUX_BIN + "\n").encode()
        cases = {
            "status": {"output": good, "status": 1},
            "diagnostics": {"output": good, "diagnostics": b"warning\n"},
            "empty": {"output": b""},
            "no newline": {"output": good.rstrip(b"\n")},
            "too many": {"output": good * 2},
            "too few": {"output": b"\n"},
            "invalid context": {"output": b"not a context\n"},
            "non-ascii": {"output": "system_u:object_r:b\u00edn_t:s0\n".encode()},
            "crlf": {"output": good.rstrip(b"\n") + b"\r\n"},
            "none marker": {"output": b"<<none>>\n"},
            "cannot run": {"output": good, "error": FileNotFoundError("missing")},
            "permission": {"output": good, "error": PermissionError("denied")},
        }
        for label, options in cases.items():
            backend, _ = self.predictor(**options)
            with self.subTest(label), self.assertRaises(ValueError):
                backend.predict("file", ["/usr/bin/x"])

    def test_malformed_queries_are_refused_before_running_anything(self) -> None:
        backend, calls = self.predictor(b"")
        for kind, paths in (("absent", ["/usr"]), ("device", ["/usr"]), ("file", []),
                            ("file", ["usr/bin"]), ("file", [5]), ("file", [None])):
            with self.subTest(kind, paths=paths), self.assertRaises(ValueError):
                backend.predict(kind, paths)
        self.assertEqual(calls, [])

    def test_run_bounded_runs_clean_bounded_tools(self) -> None:
        status, out, err = measure.run_bounded(["/usr/bin/env"])
        self.assertEqual((status, err), (0, b""))
        self.assertEqual(set(out.decode().splitlines()),
                         {"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"})
        self.assertEqual(measure.run_bounded(["/usr/bin/pwd"]), (0, b"/\n", b""))
        self.assertEqual(measure.run_bounded(["/usr/bin/false"])[0], 1)
        status, out, err = measure.run_bounded(["/usr/bin/bash", "--norc", "-c", "echo out; echo err >&2; exit 3"])
        self.assertEqual((status, out, err), (3, b"out\n", b"err\n"))
        status, out, _ = measure.run_bounded(["/usr/bin/cat"])
        self.assertEqual((status, out), (0, b""))

    def test_run_bounded_kills_runaway_tools(self) -> None:
        with self.assertRaisesRegex(ValueError, "output exceeds limit"):
            measure.run_bounded(["/usr/bin/yes"], limit=1000)
        with self.assertRaisesRegex(ValueError, "output exceeds limit"):
            measure.run_bounded(["/usr/bin/bash", "--norc", "-c", "yes >&2"], limit=1000)
        with self.assertRaisesRegex(ValueError, "timeout"):
            measure.run_bounded(["/usr/bin/sleep", "30"], timeout=0.3)
        with self.assertRaisesRegex(ValueError, "timeout"):
            measure.run_bounded(["/usr/bin/bash", "--norc", "-c", "exec 1>&- 2>&-; sleep 30"], timeout=0.5)
        with self.assertRaises(OSError):
            measure.run_bounded(["/nonexistent/tool"])

    def test_the_system_backend_runs_a_real_tool_through_the_bounded_runner(self) -> None:
        script = self.directory / "matchpathcon"
        script.write_text(
            "#!/usr/bin/bash\n"
            '[ "$1 $2 $3" = "-N -n -m" ] || exit 9\n'
            "mode=$4\nshift 4\n"
            'for path in "$@"; do echo "system_u:object_r:${mode}_t:s0"; done\n'
        )
        script.chmod(0o700)
        backend = measure.SystemBackend(matchpathcon=str(script))
        self.assertEqual(backend.predict("file", ["/usr/a", "/usr/b"]),
                         ["system_u:object_r:f_t:s0"] * 2)
        self.assertEqual(backend.predict("directory", ["/usr"]), ["system_u:object_r:d_t:s0"])
        missing = measure.SystemBackend(matchpathcon=str(self.directory / "missing"))
        with self.assertRaises(ValueError):
            missing.predict("file", ["/usr/a"])
        failing = measure.SystemBackend(matchpathcon="/usr/bin/false")
        with self.assertRaises(ValueError):
            failing.predict("file", ["/usr/a"])

    def test_is_valid_interprets_security_check_context_raw(self) -> None:
        def backend_with(result, number=0):
            def check(raw):
                self.assertIsInstance(raw, bytes)
                import ctypes
                ctypes.set_errno(number)
                return result

            return measure.SystemBackend(library=types.SimpleNamespace(
                security_check_context_raw=check))

        self.assertTrue(backend_with(0).is_valid(SELINUX_BIN))
        self.assertFalse(backend_with(-1, errno.EINVAL).is_valid(SELINUX_BIN))
        for result, number in ((-1, errno.ENOENT), (-1, 0), (-1, errno.ENODEV), (1, 0), (2, errno.EINVAL)):
            with self.subTest(result=result, number=number), self.assertRaises(ValueError):
                backend_with(result, number).is_valid(SELINUX_BIN)
        for context in ("bad context", SELINUX_BIN + "\n", "", None):
            with self.subTest(context), self.assertRaises(ValueError):
                backend_with(0).is_valid(context)

    def test_the_library_is_loaded_lazily_and_must_be_enabled(self) -> None:
        class Function:
            def __init__(self, value):
                self.value = value

            def __call__(self, *args):
                return self.value

        def fake_library(enabled):
            return types.SimpleNamespace(
                is_selinux_enabled=Function(enabled),
                security_check_context_raw=Function(0))

        with unittest.mock.patch.object(measure.ctypes, "CDLL", return_value=fake_library(1)) as cdll:
            backend = measure.SystemBackend()
            cdll.assert_not_called()
            self.assertTrue(backend.is_valid(SELINUX_BIN))
            self.assertTrue(backend.is_valid(SELINUX_DIR))
            cdll.assert_called_once_with(measure.LIBSELINUX, use_errno=True)
        for enabled in (0, -1):
            with (
                self.subTest(enabled),
                unittest.mock.patch.object(measure.ctypes, "CDLL", return_value=fake_library(enabled)),
                self.assertRaisesRegex(ValueError, "not enabled"),
            ):
                measure.SystemBackend().is_valid(SELINUX_BIN)
        for options in ({"side_effect": OSError("missing")}, {"return_value": types.SimpleNamespace()}):
            with (
                unittest.mock.patch.object(measure.ctypes, "CDLL", **options),
                self.assertRaisesRegex(ValueError, "libselinux is unavailable"),
            ):
                measure.SystemBackend().is_valid(SELINUX_BIN)

    def test_exists_uses_lstat_on_the_laboratory_root(self) -> None:
        backend = measure.SystemBackend()
        root = str(self.directory)
        (self.directory / "usr").mkdir()
        (self.directory / "usr/file").write_bytes(b"")
        (self.directory / "usr/link").symlink_to("/nonexistent/target")
        self.assertTrue(backend.exists(root, "usr"))
        self.assertTrue(backend.exists(root, "usr/file"))
        self.assertTrue(backend.exists(root, "usr/link"))
        self.assertFalse(backend.exists(root, "usr/missing"))
        self.assertFalse(backend.exists(root, "usr/file/below"))
        self.assertFalse(backend.exists(root, "nothing/at/all"))
        self.assertTrue(backend.exists("/", "usr"))
        self.assertFalse(backend.exists("/", "nonexistent-snapd_lab-path"))

    def test_exists_fails_closed_on_unreadable_or_looping_paths(self) -> None:
        backend = measure.SystemBackend()
        (self.directory / "loop").symlink_to("loop")
        with self.assertRaises(ValueError):
            backend.exists(str(self.directory), "loop/child")
        if os.geteuid() != 0:
            locked = self.directory / "locked"
            locked.mkdir()
            (locked / "child").write_bytes(b"")
            locked.chmod(0)
            self.addCleanup(locked.chmod, 0o700)
            with self.assertRaises(ValueError):
                backend.exists(str(self.directory), "locked/child")

    def test_the_real_libselinux_agrees_with_the_host_state(self) -> None:
        backend = measure.SystemBackend()
        try:
            valid = backend.is_valid(SELINUX_BIN)
        except ValueError as exc:
            self.assertIn(str(exc), {"SELinux is not enabled", "libselinux is unavailable"})
            return
        self.assertTrue(valid)
        self.assertFalse(backend.is_valid("system_u:object_r:snapd_lab_no_such_type_t:s0"))

    def test_the_real_matchpathcon_returns_policy_contexts(self) -> None:
        backend = measure.SystemBackend()
        try:
            contexts = backend.predict("directory", ["/usr"])
        except ValueError:
            self.skipTest("matchpathcon cannot query a file context store here")
        self.assertEqual(len(contexts), 1)
        self.assertRegex(contexts[0], measure.SELINUX_CONTEXT)
        self.assertEqual(len(backend.predict("file", ["/usr/bin/x", "/usr/bin/y"])), 2)
        self.assertEqual(len(backend.predict("symlink", ["/usr/bin/x"])), 1)


class CliTest(TemporaryCase):
    def run_main(self, *argv, stdin=b"", lab=None):
        out, err = io.BytesIO(), io.BytesIO()
        status = cli.main(list(argv), lab=lab, stdin=io.BytesIO(stdin), stdout=out, stderr=err)
        return status, out.getvalue(), err.getvalue()

    def run_process(self, *argv, stdin=b""):
        return subprocess.run(
            ["/usr/bin/env", "-i", *CLEAN_ENV, PYTHON, "-I", "-B", str(ROOT / "cli.py"), *argv],
            input=stdin, capture_output=True, cwd="/", timeout=120, check=False,
        )

    def test_cli_re_exports_the_measure_contract(self) -> None:
        core = sys.modules["_snapd_collector_measure"]
        self.assertIs(cli.core, core)
        for name in ("parse", "validate", "validate_request_schema", "RealLab", "MeasureError"):
            self.assertIs(getattr(cli, name), getattr(core, name))
        self.assertEqual(cli.parse(REQUEST), DOCUMENT)
        self.assertIsNone(cli.validate(DOCUMENT))
        with self.assertRaises(ValueError):
            cli.validate({})
        with self.assertRaises(ValueError):
            cli.parse(REQUEST + b"\n")

    def test_cli_falls_back_to_a_sibling_import_without_a_file_name(self) -> None:
        source = (ROOT / "cli.py").read_text()
        module = types.ModuleType("collector_cli_without_file")
        with unittest.mock.patch.object(sys, "path", [str(ROOT), *sys.path]):
            try:
                exec(compile(source, "<collector-cli>", "exec"), module.__dict__)  # noqa: S102
            finally:
                sys.modules.pop("measure", None)
        self.assertEqual(module.parse(REQUEST), DOCUMENT)
        self.assertEqual(module.validate_request_schema.__name__, "validate_request_schema")

    def test_validate_reports_the_request_digest(self) -> None:
        path = self.write("request.json", REQUEST)
        expected = producer.canonical_json(
            {"paths": len(DOCUMENT["paths"]), "sha256": sha256(REQUEST), "valid": True})
        self.assertEqual(self.run_main("validate", "--request", str(path)), (0, expected, b""))
        self.assertEqual(self.run_main("validate", stdin=REQUEST), (0, expected, b""))
        self.assertEqual(self.run_main("validate", "--request", "-", stdin=REQUEST),
                         (0, expected, b""))

    def test_validate_refuses_bad_requests_without_output(self) -> None:
        for label, data in {
            "non-canonical": REQUEST + b"\n",
            "pretty": json.dumps(DOCUMENT, indent=1).encode(),
            "duplicate": REQUEST.replace(b'"version":1', b'"version":1,"version":1'),
            "empty": b"",
            "garbage": b"\xff\xfe",
            "extra key": producer.canonical_json(dict(DOCUMENT, extra=1)),
        }.items():
            with self.subTest(label):
                path = self.write("request.json", data)
                status, out, err = self.run_main("validate", "--request", str(path))
                self.assertEqual((status, out), (1, b""))
                self.assertTrue(err.startswith(b"cli.py: error: "))
                self.assertEqual(self.run_main("validate", stdin=data)[:2], (1, b""))

    def test_validate_checks_a_label_map_against_the_request(self) -> None:
        request = self.write("request.json", REQUEST)
        labels = measure.RealLab(FakeBackend()).measure(DOCUMENT)
        good = self.write("labels.json", measure.labels_document(labels))
        self.assertEqual(self.run_main("validate", "--request", str(request),
                                       "--labels", str(good))[0], 0)
        broken = dict(labels)
        broken.pop(next(iter(broken)))
        for label, data in {
            "missing": measure.labels_document(broken),
            "extra": measure.labels_document(dict(labels, **{"usr/nope": SELINUX_BIN})),
            "generated": measure.labels_document(dict(labels, **{measure.RELEASE_PATH: SELINUX_BIN})),
            "non-canonical": json.dumps(labels, indent=1).encode(),
            "bad context": measure.labels_document(dict(labels, usr="x y")),
            "garbage": b"{",
        }.items():
            with self.subTest(label):
                path = self.write("bad.json", data)
                self.assertEqual(self.run_main("validate", "--request", str(request),
                                               "--labels", str(path))[:2], (1, b""))
        self.assertEqual(self.run_main("validate", "--request", str(request),
                                       "--labels", str(self.directory / "none"))[:2], (1, b""))

    def test_measure_prints_the_label_map_consumed_by_the_producer(self) -> None:
        lab = measure.RealLab(FakeBackend())
        status, out, err = self.run_main("measure", stdin=REQUEST, lab=lab)
        self.assertEqual((status, err), (0, b""))
        self.assertEqual(out, measure.RealLab(FakeBackend()).measure_request(REQUEST))
        self.assertEqual(producer.load_labels(str(self.write("labels.json", out)),
                                              ASSEMBLY.entries), json.loads(out))

    def test_measure_failures_print_nothing(self) -> None:
        lab = measure.RealLab(FakeBackend(invalid={SELINUX_CONFINE}))
        self.assertEqual(self.run_main("measure", stdin=REQUEST, lab=lab)[:2], (1, b""))
        lab = measure.RealLab(FakeBackend(present={measure.RELEASE_PARENT}))
        status, out, err = self.run_main("measure", stdin=REQUEST, lab=lab)
        self.assertEqual((status, out), (1, b""))
        self.assertIn(b"must be absent", err)
        self.assertEqual(self.run_main("measure", "--root", "relative", stdin=REQUEST)[:2], (1, b""))
        self.assertEqual(self.run_main("measure", stdin=REQUEST + b"\n",
                                       lab=measure.RealLab(FakeBackend()))[:2], (1, b""))

    def test_measure_output_file_is_created_exclusively_with_private_mode(self) -> None:
        output = self.directory / "labels.json"
        lab = measure.RealLab(FakeBackend())
        previous = os.umask(0)
        try:
            status, out, err = self.run_main("measure", "--output", str(output),
                                             stdin=REQUEST, lab=lab)
        finally:
            os.umask(previous)
        self.assertEqual((status, out, err), (0, b"", b""))
        self.assertEqual(output.read_bytes(), measure.RealLab(FakeBackend()).measure_request(REQUEST))
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
        before = output.read_bytes()
        self.assertEqual(self.run_main("measure", "--output", str(output), stdin=REQUEST, lab=lab)[:2],
                         (1, b""))
        self.assertEqual(output.read_bytes(), before)
        link = self.directory / "link.json"
        link.symlink_to(self.directory / "target.json")
        self.assertEqual(self.run_main("measure", "--output", str(link), stdin=REQUEST, lab=lab)[:2],
                         (1, b""))
        self.assertFalse((self.directory / "target.json").exists())
        failing = measure.RealLab(FakeBackend(invalid={SELINUX_CONFINE}))
        self.assertEqual(self.run_main("measure", "--output", str(self.directory / "never.json"),
                                       stdin=REQUEST, lab=failing)[0], 1)
        self.assertFalse((self.directory / "never.json").exists())

    def test_write_exclusive_removes_a_partial_file_on_failure(self) -> None:
        path = self.directory / "partial.json"
        with (
            unittest.mock.patch.object(os, "fsync", side_effect=OSError("disk")),
            self.assertRaises(OSError),
        ):
            cli.write_exclusive(path, b"data")
        self.assertFalse(path.exists())

    def test_usage_errors_exit_with_two(self) -> None:
        cases = [
            [], ["bogus"], ["validate", "--bogus"], ["validate", "--req", "x"],
            ["measure", "--out", "x"], ["validate", "extra"], ["measure", "--request"],
            ["validate", "--request", "a", "b"], ["--help-me"],
        ]
        for argv in cases:
            with self.subTest(argv):
                status, out, err = self.run_main(*argv, stdin=REQUEST)
                self.assertEqual((status, out), (2, b""))
                self.assertTrue(err.startswith(b"cli.py: error: "))

    def test_request_files_must_be_private_regular_non_link_files_within_limits(self) -> None:
        link = self.directory / "link.json"
        link.symlink_to(self.write("real.json", REQUEST))
        fifo = self.directory / "fifo"
        os.mkfifo(fifo)
        huge = self.directory / "huge.json"
        with huge.open("wb") as stream:
            stream.truncate(cli.MAX_REQUEST + 1)
        for path in (link, fifo, huge, self.directory, self.directory / "missing"):
            with self.subTest(path.name):
                self.assertEqual(self.run_main("validate", "--request", str(path))[:2], (1, b""))
        self.assertEqual(self.run_main("validate", stdin=b"x" * (cli.MAX_REQUEST + 1))[:2], (1, b""))
        self.assertEqual(self.run_main("validate", stdin=b"")[:2], (1, b""))

    def test_input_changing_under_the_reader_is_refused(self) -> None:
        path = self.write("request.json", REQUEST)
        original = os.fstat
        info = original(os.open(path, os.O_RDONLY))

        def lying(descriptor):
            result = original(descriptor)
            if stat.S_ISREG(result.st_mode) and result.st_size == len(REQUEST):
                return os.stat_result((result.st_mode, result.st_ino, result.st_dev,
                                       result.st_nlink, result.st_uid, result.st_gid,
                                       result.st_size + 1, 0, 0, 0))
            return result

        self.assertEqual(info.st_size, len(REQUEST))
        with unittest.mock.patch.object(os, "fstat", side_effect=lying):
            self.assertEqual(self.run_main("validate", "--request", str(path))[:2], (1, b""))

    def test_process_validate_with_an_empty_environment(self) -> None:
        path = self.write("request.json", REQUEST)
        result = self.run_process("validate", "--request", str(path))
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        self.assertEqual(json.loads(result.stdout)["valid"], True)
        self.assertEqual(self.run_process("validate", stdin=REQUEST).stdout, result.stdout)
        refused = self.run_process("validate", stdin=REQUEST + b"\n")
        self.assertEqual((refused.returncode, refused.stdout), (1, b""))
        self.assertIn(b"not canonical", refused.stderr)
        usage = self.run_process("bogus")
        self.assertEqual((usage.returncode, usage.stdout), (2, b""))

    def test_process_measure_fails_closed_without_the_dependencies(self) -> None:
        path = self.write("request.json", REQUEST)
        result = self.run_process("measure", "--request", str(path),
                                  "--root", str(self.directory / "missing-root"))
        self.assertEqual(result.stdout, b"" if result.returncode else result.stdout)
        if result.returncode == 0:
            self.assertEqual(measure.parse_labels(result.stdout, DOCUMENT),
                             json.loads(result.stdout))
        else:
            self.assertEqual(result.returncode, 1)
            self.assertTrue(result.stderr.startswith(b"cli.py: error: "))

    def test_process_measure_on_the_real_system_when_selinux_is_enabled(self) -> None:
        try:
            measure.SystemBackend().is_valid(SELINUX_BIN)
            measure.SystemBackend().predict("directory", ["/usr"])
        except ValueError:
            self.skipTest("SELinux and matchpathcon are not usable here")
        if os.path.lexists("/" + measure.RELEASE_PARENT):
            self.skipTest("the host already has the generated extension directory")
        path = self.write("request.json", REQUEST)
        result = self.run_process("measure", "--request", str(path))
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        labels = measure.parse_labels(result.stdout, DOCUMENT)
        self.assertEqual(list(labels), measure.labelled_paths(DOCUMENT))
        self.assertEqual(self.run_process("measure", "--request", str(path)).stdout, result.stdout)


class HostRequestIntegrationTest(TemporaryCase):
    def setUp(self) -> None:
        super().setUp()
        self.media = self.directory / "media"
        for name in ("producer", "rpms", "collector"):
            (self.media / name).mkdir(parents=True)
        for name in ("producer.py", "image.py", "release.py"):
            shutil.copyfile(PRODUCER_ROOT / name, self.media / "producer" / name)
        for name in ("measure.py", "cli.py"):
            shutil.copyfile(ROOT / name, self.media / "collector" / name)
        self.key = b"synthetic fedora key"
        (self.media / "fedora45.asc").write_bytes(self.key)
        self.rpm_names = [f"{name}.rpm" for name in producer.RPM_NAMES]
        for name, blob in zip(producer.RPM_NAMES, (fx.BLOBS[item] for item in producer.RPM_NAMES)):
            (self.media / "rpms" / f"{name}.rpm").write_bytes(blob)
        self.output_dir = self.directory / "published"
        self.output_dir.mkdir(mode=0o700)
        self.serial = self.write("serial.log", b"boot\nSNAPDLAB_BASE_EXIT=0\n")
        self.sources = {}

    def load_host(self, entry: str = "measure.py", payload: bytes = REQUEST):
        def digest(path):
            return sha256(Path(path).read_bytes())

        def load_collector(directory):
            self.sources[entry] = Path(directory) / entry
            module = load_fresh(f"host_collector_{Path(entry).stem}_{id(self)}", Path(directory) / entry)
            return module.parse, module.validate

        document = json.loads(payload) if payload else DOCUMENT
        lab_request = types.ModuleType("lab_request")
        lab_request.digest = digest
        lab_request.load_collector = load_collector
        lab_request.HELPER_HASHES = {name: digest(self.media / "producer" / name)
                                     for name in ("image.py", "release.py")}
        lab_request.RPM_NAMES = producer.RPM_NAMES
        lab_request.RPMS = [Path("/synthetic") / name for name in self.rpm_names]
        lab_request.RPM_HASHES = {name: sha256(fx.BLOBS[name]) for name in producer.RPM_NAMES}
        lab_request.POLICY_HASH = document.get("policy_sha256") if isinstance(document, dict) else None
        request = types.ModuleType("request")
        request.PRODUCER_SHA256 = digest(self.media / "producer/producer.py")
        request.KEY_SHA256 = sha256(self.key)
        saved = {name: sys.modules.get(name) for name in ("lab_request", "request", "host_request")}
        sys.modules.update(lab_request=lab_request, request=request)
        sys.modules.pop("host_request", None)

        def restore():
            for name, old in saved.items():
                if old is None:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = old

        self.addCleanup(restore)
        source = HOST_REQUEST.read_bytes()
        host = types.ModuleType("host_request")
        sys.modules["host_request"] = host
        exec(compile(source, str(HOST_REQUEST), "exec"), host.__dict__)  # noqa: S102
        return host, lab_request

    def frame(self, payload: bytes) -> Path:
        return self.write("frame.bin", struct.pack(">Q", len(payload)) + hashlib.sha256(payload).digest() + payload)

    def accept(self, host, payload: bytes, name: str = "request.json") -> Path:
        destination = self.output_dir / name
        host.accept_request(self.frame(payload), self.serial, 0, self.media, destination)
        return destination

    def test_the_unmodified_guard_accepts_the_collector_media_with_each_entry_point(self) -> None:
        for entry in ("measure.py", "cli.py"):
            with self.subTest(entry):
                host, _ = self.load_host(entry)
                destination = self.accept(host, REQUEST, f"{entry}.json")
                self.assertEqual(destination.read_bytes(), REQUEST)
                self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)
                self.assertEqual(self.sources[entry].parent, self.media / "collector")

    def test_parse_and_validate_have_the_signatures_the_guard_uses(self) -> None:
        for module in (measure, cli):
            document = module.parse(REQUEST.decode("utf-8"))
            self.assertEqual(document, producer.parse_request(REQUEST))
            self.assertIsNone(module.validate(document))
            self.assertEqual(document["rpms"], {name: sha256(fx.BLOBS[name]) for name in producer.RPM_NAMES})
            self.assertEqual(document["policy_sha256"], sha256(fx.POLICY_BZ2))

    def test_the_guard_rejects_what_the_collector_rejects(self) -> None:
        host, lab_request = self.load_host()
        bad = {
            "non-canonical": REQUEST + b"\n",
            "pretty": json.dumps(DOCUMENT, indent=1).encode(),
            "duplicate key": REQUEST.replace(b'"version":1', b'"version":1,"version":1'),
            "NaN": REQUEST.replace(b'"version":1', b'"version":NaN'),
            "extra key": producer.canonical_json(dict(DOCUMENT, extra=1)),
            "traversal": REQUEST.replace(b'"usr"', b'"usr/../bin"', 1),
            "bad mode": REQUEST.replace(b'"mode":493', b'"mode":4095', 1),
            "bad caps": REQUEST.replace(b'"0x012c000f"', b'"0x012c000e"'),
            "invalid utf-8": b"\xff" + REQUEST,
            "other rpm hash": producer.canonical_json(
                dict(DOCUMENT, rpms=dict(DOCUMENT["rpms"], snapd="0" * 64))),
            "other policy hash": producer.canonical_json(dict(DOCUMENT, policy_sha256="0" * 64)),
        }
        for label, payload in bad.items():
            with self.subTest(label), self.assertRaisesRegex(ValueError, "request rejected"):
                self.accept(host, payload, f"bad-{len(label)}-{sha256(payload)[:8]}.json")
        self.assertEqual(os.listdir(self.output_dir), [])
        self.assertEqual(lab_request.POLICY_HASH, DOCUMENT["policy_sha256"])

    def test_the_guard_refuses_media_with_a_modified_collector_only_through_its_pins(self) -> None:
        host, _ = self.load_host()
        (self.media / "collector/measure.py").write_text(
            (ROOT / "measure.py").read_text().replace("MAX_PATHS = 100_000", "MAX_PATHS = 1"))
        with self.assertRaisesRegex(ValueError, "request rejected"):
            self.accept(host, REQUEST, "changed.json")
        self.assertEqual(os.listdir(self.output_dir), [])


def load_fresh(name: str, path: Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


class SelfContainmentTest(TemporaryCase):
    def test_the_two_collector_files_work_alone_in_an_empty_directory(self) -> None:
        for name in ("measure.py", "cli.py"):
            shutil.copyfile(ROOT / name, self.directory / name)
        path = self.write("request.json", REQUEST)
        result = subprocess.run(
            ["/usr/bin/env", "-i", *CLEAN_ENV, PYTHON, "-I", "-B",
             str(self.directory / "cli.py"), "validate", "--request", str(path)],
            capture_output=True, cwd="/", timeout=120, check=False)
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        self.assertEqual(sorted(os.listdir(self.directory)), ["cli.py", "measure.py", "request.json"])

    def test_importing_the_modules_has_no_side_effects(self) -> None:
        code = (
            "import importlib.util, sys, os\n"
            "before = (set(sys.modules), os.getcwd(), dict(os.environ))\n"
            "for name in ('measure', 'cli'):\n"
            f"    spec = importlib.util.spec_from_file_location(name, {str(self.directory / 'measure.py')!r}"
            " if name == 'measure' else " + repr(str(self.directory / "cli.py")) + ")\n"
            "    module = importlib.util.module_from_spec(spec)\n"
            "    sys.modules[name] = module\n"
            "    spec.loader.exec_module(module)\n"
            "assert os.getcwd() == before[1] and dict(os.environ) == before[2]\n"
            "print('ok')\n"
        )
        for name in ("measure.py", "cli.py"):
            shutil.copyfile(ROOT / name, self.directory / name)
        result = subprocess.run(
            ["/usr/bin/env", "-i", *CLEAN_ENV, PYTHON, "-I", "-B", "-c", code],
            capture_output=True, cwd="/", timeout=120, check=False)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"ok\n", b""))
        self.assertEqual(sorted(os.listdir(self.directory)), ["cli.py", "measure.py"])


if __name__ == "__main__":
    unittest.main()
