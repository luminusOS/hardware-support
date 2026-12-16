import hashlib
import importlib.util
import io
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import backend
import guest_export
import guest_request
import lab_request as lab
import orchestration
import request
import selection
from test_base_prep import HOST, ROOT

PRODUCER = ROOT.parents[1] / "extensions/snapd"


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


host = load(HOST)
fixtures = load(PRODUCER / "tests/snapd_fixtures.py")


def digest(data):
    return hashlib.sha256(data).hexdigest()


class PrepTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.db = self.root / "rpmdb.sqlite"
        self.db.write_bytes(b"fixture")

    def test_private_database_rejects_journal_and_wal_even_when_empty(self):
        for suffix in ("-wal", "-journal"):
            for payload in (b"", b"not empty"):
                sidecar = Path(str(self.db) + suffix)
                sidecar.write_bytes(payload)
                with (
                    self.subTest(suffix=suffix, content=payload),
                    self.assertRaises(ValueError),
                    backend.private_rpm(self.db, self.root),
                ):
                    self.fail("unsettled database copied")
                sidecar.unlink()

    def test_cloud_image_empty_wal_settles_before_strict_copy(self):
        self.db.unlink()
        db = sqlite3.connect(self.db)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE Packages (id INTEGER PRIMARY KEY)")
        db.close()
        wal = Path(str(self.db) + "-wal")
        wal.touch()
        with self.assertRaises(ValueError):
            backend.quiescent(self.db)
        backend.settle_cloud_rpm(self.db)
        self.assertFalse(wal.exists())
        backend.quiescent(self.db)

    def test_settle_refuses_active_wal_journal_or_link(self):
        for suffix, contents in (("-wal", b"busy"), ("-journal", b""), ("-wal", None)):
            sidecar = Path(str(self.db) + suffix)
            if contents is None:
                sidecar.symlink_to(self.db)
            else:
                sidecar.write_bytes(contents)
            with self.subTest(suffix=suffix, contents=contents), self.assertRaises(ValueError):
                backend.settle_cloud_rpm(self.db)
            self.assertTrue(sidecar.exists())
            sidecar.unlink()

    def test_dependency_check_never_installs_the_trio(self):
        commands = []

        def run(argv):
            commands.append(argv)
            if "--dbpath" in argv:
                path = Path(argv[argv.index("--dbpath") + 1])
                self.assertNotEqual(path, self.db.parent)
                self.assertEqual((path / self.db.name).read_bytes(), b"fixture")
                self.assertTrue(path.is_relative_to(self.root))
            return subprocess.CompletedProcess(argv, 0, b"", b"")

        obj = backend.Backend(run=run, database=self.db, work=self.root)
        obj.check_dependencies()
        command = commands[-1]
        self.assertTrue({"--test", "--noscripts", "--notriggers", "--noplugins", "-i"}
                        .issubset(command))
        self.assertTrue(all(str(path) in command for path in lab.RPMS))
        self.assertEqual(sorted(self.root.iterdir()), [self.db])

    def test_checks_version_of_exact_provision(self):
        capability = "selinux-policy-base"
        for version, result in (("45.23-1.fc45", True), ("42.10", True), ("42.9-1.fc45", False)):
            provisions = f"selinux-policy = 45.23-1.fc45\n{capability} = {version}\n"
            self.assertIs(backend.meets_minimum(provisions, capability, "42.10"), result)
        self.assertFalse(backend.meets_minimum("selinux-policy = 45.23", capability, "42.10"))

    def test_offline_selection_and_postcondition(self):
        complete = frozenset(selection.REQUIREMENTS) | {"kmod(squashfs.ko)"}
        obj = Mock()
        obj.observe.side_effect = [
            selection.Facts(complete - {"xdelta"}, frozenset(), True, False),
            selection.Facts(complete, frozenset({"xdelta"}), True, False),
        ]
        orchestration.prepare(obj, confirmed=True)
        self.assertEqual(obj.check_environment.call_count, 2)
        argv = obj.transaction.call_args.args[0]
        for value in ("--no-plugins", "--repo=snapd_lab",
                      "--repofrompath=snapd_lab,file:///mnt/snapd_lab/rpms",
                      "--setopt=install_weak_deps=0", "--setopt=snapd_lab.pkg_gpgcheck=1",
                      "--exclude=snapd,snap-confine,snapd-selinux"):
            self.assertIn(value, argv)
        self.assertEqual(argv[-2:], ("install", "xdelta"))

    def test_inventory_requires_no_trio_or_policy(self):
        for names, modules in ((b"bash\nsnapd\n", b"base\n"),
                               (b"bash\n", b"base\nsnappy\n"), (b"", b"base\n")):
            def run(argv, names=names, modules=modules):
                data = modules if "semodule" in argv[0] else names
                return subprocess.CompletedProcess(argv, 0, data, b"")

            obj = backend.Backend(run=run, database=self.db, work=self.root)
            with self.subTest(names=names, modules=modules), self.assertRaises(ValueError):
                selection.select_support(obj.observe("before"))

    def test_transaction_bound_to_observed_missing_provider(self):
        commands = []

        def run(argv):
            if argv[0] == "semodule":
                data = b"base\n"
            elif argv[0] == "dnf5":
                config = (self.root / "dnf.conf").read_text()
                self.assertIn("reposdir=" + str(self.root / "repos"), config)
                self.assertIn("pkg_gpgcheck=1", config)
                commands.append(argv)
                data = b""
            elif "--provides" in argv:
                data = b"selinux-policy = 45.23-1.fc45\nselinux-policy-base = 45.23-1.fc45\n"
            elif any(" >= " in token for token in argv) or "xdelta" in argv:
                return subprocess.CompletedProcess(argv, 1, b"", b"")
            else:
                data = b"bash\n"
            return subprocess.CompletedProcess(argv, 0, data, b"")

        obj = backend.Backend(run=run, database=self.db, work=self.root)
        obj.check_environment = Mock()
        selection_result = selection.select_support(obj.observe("before"))
        self.assertEqual(selection_result.packages, ("xdelta",))
        argv = selection_result.dnf_argv
        with self.assertRaises(ValueError):
            obj.transaction(("dnf5", "install", "snapd"))
        approved = (argv[0], "-y", *argv[1:])
        obj.transaction(approved)
        with self.assertRaises(ValueError):
            obj.transaction(approved)
        key = "--setopt=snapd_lab.gpgkey=file:///mnt/snapd_lab/fedora45.asc"
        self.assertEqual(commands, [(approved[0], key, *approved[1:])])
        self.assertFalse((self.root / "dnf.conf").exists())

    def test_guard_refuses_host(self):
        with patch("backend.os.geteuid", return_value=1000), self.assertRaises(lab.LabFailure):
            backend.Backend().check_environment()


class ExportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.media = self.root / "media"
        shutil.copytree(PRODUCER, self.media / "producer", ignore=shutil.ignore_patterns("tests"))
        shutil.copytree(ROOT / "collector", self.media / "collector")
        (self.media / "rpms").mkdir()
        for name, data in fixtures.BLOBS.items():
            (self.media / "rpms" / lab.RPM_FILES[name]).write_bytes(data)
        (self.media / "fedora45.asc").write_bytes(fixtures.KEY)
        self.release = self.root / "release"
        self.release.write_bytes(fixtures.OS_RELEASE)
        self.serial = self.root / "serial"
        self.frame = self.root / "frame"
        self.destination = self.root / "request"
        self.base = Mock()
        self.base.observe.return_value = selection.Facts(
            frozenset(selection.REQUIREMENTS) | {"kmod(squashfs.ko)"}, frozenset(), True, False)
        self.base.database = self.root / "rpmdb.sqlite"
        self.base.database.write_bytes(b"fixture")
        self.enterContext(patch.object(request, "DATABASE", str(self.base.database)))
        self.base.run.side_effect = self.produce
        self.io = guest_request.GuestIO(self.base, self.media, self.release)
        self.io.missing_tools = lambda tools: []
        self.log = []
        self.channel = io.BytesIO()

    def produce(self, argv):
        self.assertEqual(argv[2:5], ("measurement-request", "--base", "/"))
        self.assertNotIn("--root", argv)
        producer = fixtures.producer
        services = producer.Services(rpm=fixtures.FakeRpm(), os_release=self.release)
        self.payload = producer.measurement_request(
            services, base=argv[4], key_path=argv[6], rpm_paths=list(argv[8::2]))
        return subprocess.CompletedProcess(argv, 0, self.payload, b"")

    def pin_fixtures(self):
        self.enterContext(patch.object(request, "KEY_SHA256", digest(fixtures.KEY)))
        self.enterContext(patch.object(lab, "POLICY_HASH", digest(fixtures.POLICY_BZ2)))
        self.enterContext(patch.object(lab, "RPM_HASHES", {
            name: digest(blob) for name, blob in fixtures.BLOBS.items()
        }))

    def export(self):
        guest_export.export(self.io, self.channel, self.log.append)
        self.frame.write_bytes(self.channel.getvalue())
        self.serial.write_bytes(("".join(self.log) + "SNAPDLAB_BASE_EXIT=0\n").encode())

    def accept(self):
        host.accept_request(self.frame, self.serial, 0, self.media, self.destination)

    def test_current_pins_and_schema(self):
        self.assertEqual(lab.digest(PRODUCER / "producer.py"), request.PRODUCER_SHA256)
        self.assertTrue(lab.pins_complete())
        for name, value in lab.HELPER_HASHES.items():
            self.assertEqual(lab.digest(PRODUCER / name), value)
        parse, validate = lab.load_collector(ROOT / "collector")
        with self.assertRaises(ValueError):
            validate(parse("{}"))

    def test_producer_to_guest_to_real_host_receiver(self):
        self.pin_fixtures()
        self.export()
        self.assertEqual(self.log, [lab.STAGE_PREFIX + step + "\n" for step in lab.STAGES])
        self.assertNotIn(b"usr/share/rpm", self.payload)
        self.assertNotIn(b"{", self.serial.read_bytes())
        self.assertEqual(self.serial.read_bytes().count(b"SNAPDLAB_BASE_EXIT="), 1)
        self.accept()
        self.assertEqual(self.destination.read_bytes(), self.payload)
        self.assertEqual(self.destination.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(ValueError):
            self.accept()

    def test_receiver_rejects_damaged_frames_or_bad_serial(self):
        self.pin_fixtures()
        self.export()
        good = self.serial.read_bytes()
        frame = self.frame.read_bytes()
        for data, serial in ((frame[:-1], good), (frame + b"x", good),
                             (frame[:8] + bytes(32) + frame[40:], good),
                             (frame, good[:-1]), (frame, good + b"SNAPDLAB_BASE_EXIT=0\n")):
            self.frame.write_bytes(data)
            self.serial.write_bytes(serial)
            with self.assertRaises(ValueError):
                self.accept()
            self.assertFalse(self.destination.exists())

    def test_modified_collector_is_not_loaded(self):
        self.pin_fixtures()
        (self.media / "collector/measure.py").write_text("raise AssertionError()")
        with self.assertRaises(ValueError):
            self.export()
        self.assertEqual(self.channel.getvalue(), b"")

    def test_untrusted_inputs_block_production(self):
        with self.assertRaises(ValueError):
            self.export()
        self.base.run.assert_not_called()
        self.assertEqual(self.channel.getvalue(), b"")

    def test_modified_rpm_helper_or_key_prevents_subprocess(self):
        self.pin_fixtures()
        for name in ("producer/image.py", "fedora45.asc", "rpms/" + lab.RPM_FILES["snapd"]):
            path = self.media / name
            original = path.read_bytes()
            path.write_bytes(original + b"x")
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.export()
            path.write_bytes(original)
        self.base.run.assert_not_called()
        self.assertEqual(self.channel.getvalue(), b"")

    def test_wrong_policy_pin_prevents_transfer(self):
        self.pin_fixtures()
        with patch.object(lab, "POLICY_HASH", "0" * 64), self.assertRaises(ValueError):
            self.export()
        self.assertEqual(self.channel.getvalue(), b"")
        self.assertNotIn(lab.STAGE_PREFIX + "transfer\n", self.log)

    def test_frame_bounds_and_short_writes(self):
        for payload in (b"x", b"x" * lab.MAX_REQUEST):
            channel = io.BytesIO()
            guest_export.write_frame(channel, payload)
            channel.seek(0)
            self.assertEqual(host.read_frame(channel), payload)
        channel = Mock()
        channel.write.return_value = 1
        with self.assertRaises(OSError):
            guest_export.write_frame(channel, b"abc")

    def test_guest_cli_writes_only_diagnostics_to_verified_tty(self):
        self.pin_fixtures()
        terminal = os.stat("/dev/null")
        channel = self.enterContext(patch.object(guest_export, "open_channel"))
        channel.return_value.__enter__.return_value = self.channel
        self.enterContext(patch.object(guest_export, "SERIAL", Path("/dev/null")))
        self.enterContext(patch.object(guest_request, "GuestIO", return_value=self.io))
        original = os.fstat
        self.enterContext(patch.object(os, "fstat", side_effect=lambda fd:
                                      terminal if fd == 3 else original(fd)))
        writes = []
        self.enterContext(patch.object(os, "write", side_effect=lambda fd, msg:
                                      writes.append((fd, msg)) or len(msg)))
        self.assertEqual(guest_export.main([guest_export.CONFIRM]), 0)
        self.assertEqual(writes, [(3, (lab.STAGE_PREFIX + stage + "\n").encode())
                                  for stage in lab.STAGES])
        self.channel.seek(0)
        self.assertEqual(host.read_frame(self.channel), self.payload)

    def test_no_output_for_invalid_sizes(self):
        for payload in (b"", b"x" * (lab.MAX_REQUEST + 1)):
            with self.assertRaises(ValueError):
                guest_export.write_frame(self.channel, payload)
        self.assertEqual(self.channel.getvalue(), b"")

    def test_serial_requires_explicit_confirmation_before_opening_the_port(self):
        with (
            patch.object(guest_export, "SERIAL", Path("/dev/null")),
            patch.object(guest_export, "open_channel") as channel,
        ):
            self.assertNotEqual(guest_export.main([]), 0)
            channel.assert_not_called()

    def test_wrong_channel_and_unexpected_args_fail(self):
        with self.assertRaises(ValueError):
            guest_export.open_channel(self.root)
        with self.assertRaises(ValueError):
            self.io.run_request(("python3", "producer.py", "--root", "/"))
        with patch.object(os, "open") as opened:
            self.assertNotEqual(guest_export.main(["--root", "/"]), 0)
            opened.assert_not_called()
