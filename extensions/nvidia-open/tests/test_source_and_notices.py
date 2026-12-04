import gzip
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from candidate_archive_fixture import BIN, assemble, check_candidate, load, packer
from test_assemble_local_candidate import make_modinfo_stub

ENTRY = BIN / "source-and-notices.py"
NOTICES = (
    "NVIDIA-LICENSE",
    "NVIDIA-acknowledgements.html",
    "NVIDIA-supported-gpus-LICENSE",
    "kernel-open-COPYING",
)
SOURCE_ARCHIVE = "open-gpu-kernel-modules-620.70.06.tar.gz"
PAYLOAD_FILES = NOTICES + (SOURCE_ARCHIVE,)
ENTRIES = PAYLOAD_FILES + ("SHA256SUMS",)


def load_companion():
    if not ENTRY.is_file():
        raise AssertionError(f"missing {ENTRY}")
    spec = importlib.util.spec_from_file_location("source_and_notices", ENTRY)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_fixture_files(directory: Path) -> tuple[dict[str, Path], dict[str, str]]:
    directory.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}
    pins: dict[str, str] = {}
    for index, name in enumerate(PAYLOAD_FILES, start=1):
        payload = f"fixture companion payload {index}: {name}\n".encode("utf-8")
        path = directory / name
        path.write_bytes(payload)
        os.utime(path, (1700000000 + index * 100, 1700000000 + index * 100))
        paths[name] = path
        pins[name] = hashlib.sha256(payload).hexdigest()
    return paths, pins


def fixture_repo_pins(pins: dict[str, str]) -> dict[str, str]:
    return {
        "NVIDIA-LICENSE": pins["NVIDIA-LICENSE"],
        SOURCE_ARCHIVE: pins[SOURCE_ARCHIVE],
    }


@contextmanager
def patched_repo_pins(companion, pins: dict[str, str]):
    with patch.object(companion, "repo_pins", return_value=fixture_repo_pins(pins)):
        yield


def make_fixture_cli_copy(root: Path, pins: dict[str, str]) -> Path:
    ext = root / "ext"
    bin_dir = ext / "bin"
    manifests_dir = ext / "manifests"
    bin_dir.mkdir(parents=True)
    manifests_dir.mkdir(parents=True)
    script = bin_dir / "source-and-notices.py"
    source_text = ENTRY.read_text(encoding="utf-8").replace(
        "bc9fa156dcdc5e0ed19c3c9ea70cfe2b8c9a0fdc415426af1ba5c3a1f9a7238d",
        pins[SOURCE_ARCHIVE],
    )
    script.write_text(source_text, encoding="utf-8")
    script.chmod(0o755)
    (manifests_dir / "nvidia-620.70.06.json").write_text(
        json.dumps({"vendor_archive": {"license_sha256": pins["NVIDIA-LICENSE"]}}),
        encoding="utf-8",
    )
    return script


def write_custom_targz(
    dest: Path,
    members: list[tuple[tarfile.TarInfo, bytes | None]],
    *,
    gzip_mtime: int = 0,
    gzip_filename: str = "",
    trailing: bytes = b"",
) -> None:
    raw = io.BytesIO()
    with gzip.GzipFile(filename=gzip_filename, mode="wb", fileobj=raw,
                       compresslevel=9, mtime=gzip_mtime) as gz:
        with tarfile.open(fileobj=gz, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
            for info, data in members:
                if data is None:
                    archive.addfile(info)
                else:
                    archive.addfile(info, io.BytesIO(data))
    dest.write_bytes(raw.getvalue() + trailing)


def canonical_tarinfo(name: str, size: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.mode = 0o644
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = 0
    info.type = tarfile.REGTYPE
    info.size = size
    return info


class SourceAndNoticesTests(unittest.TestCase):
    def test_documented_cli_enforces_repo_pins_by_default_fail_closed(self):
        companion = load_companion()
        manifest = json.loads((BIN.parent / "manifests/nvidia-620.70.06.json").read_text())
        ci_fetch = load("ci-fetch.py")
        repo_pins = companion.repo_pins()
        self.assertEqual(repo_pins["NVIDIA-LICENSE"], manifest["vendor_archive"]["license_sha256"])
        self.assertEqual(repo_pins[SOURCE_ARCHIVE], ci_fetch.SOURCE_SHA256)
        self.assertIn(f"source_sha={repo_pins[SOURCE_ARCHIVE]}\n",
                      (BIN / "build-modules.sh").read_text())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = root / "inputs"
            paths, pins = make_fixture_files(inputs)
            out_dir = root / "out"
            out_dir.mkdir(mode=0o700)
            archive = out_dir / "source-and-notices.tar.gz"

            # Exact documented CLI command from docs/candidate-handoff.md must fail closed
            # when --pins-json diverges from repository pins, even if self-consistent.
            cli_build = subprocess.run(
                [sys.executable, str(ENTRY), "build",
                 "--output", str(archive),
                 "--pins-json", json.dumps(pins),
                 "--input-dir", str(inputs)],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(cli_build.returncode, 0)
            self.assertIn("repository pin", cli_build.stderr)
            self.assertFalse(archive.exists())

            # Partial divergence (only license or only source) must also fail closed by default.
            for pin_name in ("NVIDIA-LICENSE", SOURCE_ARCHIVE):
                with self.subTest(divergent_repo_pin=pin_name):
                    mixed_pins = pins | {
                        other: expected for other, expected in repo_pins.items() if other != pin_name
                    }
                    with self.assertRaisesRegex(ValueError, "repository pin"):
                        companion.build(archive, mixed_pins, input_dir=inputs)
                    self.assertFalse(archive.exists())

            # Craft a self-consistent canonical archive using synthetic fixture bytes and verify
            # that unmodified verify CLI rejects it both WITH and WITHOUT --pins-json.
            payloads = {name: paths[name].read_bytes() for name in PAYLOAD_FILES}
            sums = "".join(f"{pins[name]}  {name}\n" for name in PAYLOAD_FILES).encode("ascii")
            members = [(canonical_tarinfo(n, len(payloads[n])), payloads[n]) for n in PAYLOAD_FILES]
            members.append((canonical_tarinfo("SHA256SUMS", len(sums)), sums))
            write_custom_targz(archive, members)

            cli_verify_with_pins = subprocess.run(
                [sys.executable, str(ENTRY), "verify",
                 "--archive", str(archive),
                 "--pins-json", json.dumps(pins)],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(cli_verify_with_pins.returncode, 0)
            self.assertIn("repository pin", cli_verify_with_pins.stderr)

            cli_verify_without_pins = subprocess.run(
                [sys.executable, str(ENTRY), "verify",
                 "--archive", str(archive)],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(cli_verify_without_pins.returncode, 0)
            self.assertIn("repository pin", cli_verify_without_pins.stderr)

            # No optional --enforce-repo-pins flag should remain since enforcement is default.
            flag_check = subprocess.run(
                [sys.executable, str(ENTRY), "verify",
                 "--archive", str(archive),
                 "--enforce-repo-pins"],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(flag_check.returncode, 0)
            self.assertIn("unrecognized arguments", flag_check.stderr)

    def test_deterministic_archive_across_directories_mtimes_and_input_modes(self):
        companion = load_companion()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first_dir = root / "run-a"
            second_dir = root / "run-b"
            first_paths, pins = make_fixture_files(first_dir)
            second_paths, second_pins = make_fixture_files(second_dir)
            self.assertEqual(pins, second_pins)
            for index, path in enumerate(second_paths.values(), start=1):
                os.utime(path, (1800000000 + index * 999, 1800000000 + index * 999))

            out_dir = root / "out"
            out_dir.mkdir(mode=0o700)
            archive_a = out_dir / "a-source-and-notices.tar.gz"
            archive_b = out_dir / "b-source-and-notices.tar.gz"
            archive_cli = out_dir / "cli-source-and-notices.tar.gz"
            cli_copy = make_fixture_cli_copy(root, pins)

            with patched_repo_pins(companion, pins):
                report_a = companion.build(archive_a, pins, input_dir=first_dir)
                report_b = companion.build(
                    archive_b,
                    pins,
                    file_arguments=[f"{name}={second_paths[name]}" for name in reversed(PAYLOAD_FILES)],
                )
            cli_build = subprocess.run(
                [sys.executable, str(cli_copy), "build",
                 "--output", str(archive_cli),
                 "--pins-json", json.dumps(pins),
                 "--input-dir", str(first_dir)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(cli_build.returncode, 0, cli_build.stderr)
            report_cli = json.loads(cli_build.stdout)

            raw_a = archive_a.read_bytes()
            self.assertEqual(raw_a, archive_b.read_bytes())
            self.assertEqual(raw_a, archive_cli.read_bytes())
            self.assertEqual(report_a, report_b)
            self.assertEqual(report_a, report_cli)
            self.assertEqual(archive_a.stat().st_mode & 0o777, 0o600)
            self.assertEqual(raw_a[:8], b"\x1f\x8b\x08\x00\x00\x00\x00\x00")

            with gzip.GzipFile(fileobj=io.BytesIO(raw_a), mode="rb") as gz:
                with tarfile.open(fileobj=gz, mode="r:") as archive:
                    self.assertEqual(archive.getnames(), list(ENTRIES))
                    for member, name in zip(archive.getmembers(), ENTRIES):
                        self.assertEqual((member.mode, member.uid, member.gid, member.mtime),
                                         (0o644, 0, 0, 0))
                        self.assertEqual((member.uname, member.gname, member.pax_headers),
                                         ("", "", {}))
                        self.assertTrue(member.isreg())

            with patched_repo_pins(companion, pins):
                verified = companion.verify(archive_a, expected_pins=pins)
                self.assertEqual(verified, report_a)
            cli_verify = subprocess.run(
                [sys.executable, str(cli_copy), "verify",
                 "--archive", str(archive_a),
                 "--pins-json", json.dumps(pins)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(cli_verify.returncode, 0, cli_verify.stderr)
            self.assertEqual(json.loads(cli_verify.stdout), report_a)

            extract_dir = root / "extracted"
            extract_dir.mkdir()
            subprocess.run(["tar", "-xzf", str(archive_a), "-C", str(extract_dir)], check=True)
            sha_check = subprocess.run(
                ["sha256sum", "-c", "SHA256SUMS"],
                cwd=extract_dir, capture_output=True, text=True, check=False,
            )
            self.assertEqual(sha_check.returncode, 0, sha_check.stderr)

    def test_missing_each_required_notice_or_source_is_refused(self):
        companion = load_companion()
        for missing_name in PAYLOAD_FILES:
            with self.subTest(missing=missing_name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                inputs = root / "inputs"
                paths, pins = make_fixture_files(inputs)
                out_dir = root / "out"
                out_dir.mkdir(mode=0o700)
                archive = out_dir / "source-and-notices.tar.gz"

                paths[missing_name].unlink()
                with patched_repo_pins(companion, pins):
                    with self.assertRaises(ValueError):
                        companion.build(archive, pins, input_dir=inputs)
                    self.assertFalse(archive.exists())

                    remaining_args = [
                        f"{name}={path}" for name, path in paths.items() if name != missing_name
                    ]
                    with self.assertRaises(ValueError):
                        companion.build(archive, pins, file_arguments=remaining_args)
                    self.assertFalse(archive.exists())

    def test_rejects_empty_files_symlinks_hardlinks_fifos_and_extra_entries(self):
        companion = load_companion()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_dir = root / "out"
            out_dir.mkdir(mode=0o700)
            archive = out_dir / "source-and-notices.tar.gz"

            # Empty content
            for target_name in PAYLOAD_FILES:
                with self.subTest(empty=target_name):
                    inputs = root / f"empty-{target_name}"
                    paths, pins = make_fixture_files(inputs)
                    paths[target_name].write_bytes(b"")
                    pins[target_name] = hashlib.sha256(b"").hexdigest()
                    with patched_repo_pins(companion, pins):
                        with self.assertRaises(ValueError):
                            companion.build(archive, pins, input_dir=inputs)
                    self.assertFalse(archive.exists())

            # Symlink, hardlink, FIFO, directory
            for kind in ("symlink", "hardlink", "fifo", "directory"):
                with self.subTest(kind=kind):
                    inputs = root / f"special-{kind}"
                    paths, pins = make_fixture_files(inputs)
                    victim = paths[NOTICES[0]]
                    if kind == "symlink":
                        real = root / "real-license"
                        real.write_bytes(victim.read_bytes())
                        victim.unlink()
                        victim.symlink_to(real)
                    elif kind == "hardlink":
                        os.link(victim, root / "hardlink-alias")
                    elif kind == "fifo":
                        victim.unlink()
                        os.mkfifo(victim)
                    else:
                        victim.unlink()
                        victim.mkdir()
                    with patched_repo_pins(companion, pins):
                        with self.assertRaises(ValueError):
                            companion.build(archive, pins, input_dir=inputs)
                    self.assertFalse(archive.exists())

            # Extra entry in input_dir
            inputs = root / "extra-dir"
            paths, pins = make_fixture_files(inputs)
            (inputs / "unexpected.txt").write_bytes(b"extra")
            with patched_repo_pins(companion, pins):
                with self.assertRaises(ValueError):
                    companion.build(archive, pins, input_dir=inputs)
                self.assertFalse(archive.exists())
                (inputs / "unexpected.txt").unlink()

                # Extra / unknown / duplicate --file argument
                base_args = [f"{name}={path}" for name, path in paths.items()]
                with self.assertRaises(ValueError):
                    companion.build(archive, pins, file_arguments=base_args + [f"extra.txt={paths[NOTICES[0]]}"])
                self.assertFalse(archive.exists())
                with self.assertRaises(ValueError):
                    companion.build(archive, pins, file_arguments=base_args + [f"{NOTICES[0]}={paths[NOTICES[0]]}"])
                self.assertFalse(archive.exists())

    def test_rejects_hash_mismatch_and_invalid_pins_at_build_time(self):
        companion = load_companion()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = root / "inputs"
            paths, pins = make_fixture_files(inputs)
            out_dir = root / "out"
            out_dir.mkdir(mode=0o700)
            archive = out_dir / "source-and-notices.tar.gz"

            for target_name in PAYLOAD_FILES:
                with self.subTest(tampered_pin=target_name):
                    bad_pins = pins | {target_name: "0" * 64}
                    with patched_repo_pins(companion, bad_pins):
                        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                            companion.build(archive, bad_pins, input_dir=inputs)
                    self.assertFalse(archive.exists())

            with patched_repo_pins(companion, pins):
                for bad_pins in (
                    {k: v for k, v in pins.items() if k != NOTICES[0]},
                    pins | {"extra": "a" * 64},
                    pins | {NOTICES[0]: "A" * 64},
                    pins | {NOTICES[0]: "short"},
                ):
                    with self.subTest(bad_pins=bad_pins):
                        with self.assertRaises(ValueError):
                            companion.build(archive, bad_pins, input_dir=inputs)
                        self.assertFalse(archive.exists())

            duplicate_json = json.dumps(pins)[:-1] + f',"{NOTICES[0]}":"{"0" * 64}"}}'
            result = subprocess.run(
                [sys.executable, str(ENTRY), "build",
                 "--output", str(archive),
                 "--pins-json", duplicate_json,
                 "--input-dir", str(inputs)],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("duplicate", result.stderr)
            self.assertFalse(archive.exists())

    def test_verifier_rejects_tampered_hashes_symlinks_extra_members_and_nondeterminism(self):
        companion = load_companion()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = root / "inputs"
            paths, pins = make_fixture_files(inputs)
            payloads = {name: paths[name].read_bytes() for name in PAYLOAD_FILES}
            sums = "".join(f"{pins[name]}  {name}\n" for name in PAYLOAD_FILES).encode("ascii")

            def canonical_members():
                result = [(canonical_tarinfo(n, len(payloads[n])), payloads[n]) for n in PAYLOAD_FILES]
                result.append((canonical_tarinfo("SHA256SUMS", len(sums)), sums))
                return result

            with patched_repo_pins(companion, pins):
                # 1. Tampered member bytes with original SHA256SUMS
                tampered_member = root / "tampered-member.tar.gz"
                members = canonical_members()
                bad_bytes = b"X" + payloads[NOTICES[0]][1:]
                members[0] = (canonical_tarinfo(NOTICES[0], len(bad_bytes)), bad_bytes)
                write_custom_targz(tampered_member, members)
                with self.assertRaisesRegex(ValueError, "SHA256SUMS"):
                    companion.verify(tampered_member)

                # 2. Tampered member AND self-consistent SHA256SUMS rejected against expected_pins
                consistent_tamper = root / "consistent-tamper.tar.gz"
                bad_notice_bytes = b"X" + payloads[NOTICES[1]][1:]
                bad_pins = pins | {NOTICES[1]: hashlib.sha256(bad_notice_bytes).hexdigest()}
                bad_sums = "".join(f"{bad_pins[name]}  {name}\n" for name in PAYLOAD_FILES).encode("ascii")
                members = canonical_members()
                members[1] = (canonical_tarinfo(NOTICES[1], len(bad_notice_bytes)), bad_notice_bytes)
                members[-1] = (canonical_tarinfo("SHA256SUMS", len(bad_sums)), bad_sums)
                write_custom_targz(consistent_tamper, members)
                with self.assertRaisesRegex(ValueError, "pin SHA-256 mismatch"):
                    companion.verify(consistent_tamper, expected_pins=pins)

                # 3. Missing member (each notice)
                for idx, missing in enumerate(NOTICES):
                    with self.subTest(missing_in_archive=missing):
                        missing_archive = root / f"missing-{idx}.tar.gz"
                        subset = [m for m in canonical_members() if m[0].name != missing]
                        write_custom_targz(missing_archive, subset)
                        with self.assertRaises(ValueError):
                            companion.verify(missing_archive, expected_pins=pins)

                # 4. Extra member appended at end
                extra_archive = root / "extra-member.tar.gz"
                write_custom_targz(
                    extra_archive,
                    canonical_members() + [(canonical_tarinfo("extra.txt", 5), b"extra")],
                )
                with self.assertRaisesRegex(ValueError, "unexpected extra member"):
                    companion.verify(extra_archive, expected_pins=pins)

                # 5. Symlink member inside tar
                symlink_member = root / "symlink-member.tar.gz"
                members = canonical_members()
                link_info = canonical_tarinfo(NOTICES[0], 0)
                link_info.type = tarfile.SYMTYPE
                link_info.linkname = NOTICES[1]
                members[0] = (link_info, None)
                write_custom_targz(symlink_member, members)
                with self.assertRaises(ValueError):
                    companion.verify(symlink_member, expected_pins=pins)

                # 6. Empty member inside tar
                empty_member = root / "empty-member.tar.gz"
                members = canonical_members()
                members[1] = (canonical_tarinfo(NOTICES[1], 0), b"")
                write_custom_targz(empty_member, members)
                with self.assertRaises(ValueError):
                    companion.verify(empty_member)

                # 7. Non-zero mtime in tar header
                bad_tar_mtime = root / "bad-tar-mtime.tar.gz"
                members = canonical_members()
                members[0][0].mtime = 123456
                write_custom_targz(bad_tar_mtime, members)
                with self.assertRaises(ValueError):
                    companion.verify(bad_tar_mtime, expected_pins=pins)

                # 8. Non-zero gzip mtime, embedded gzip filename, trailing bytes
                for label, kwargs in (
                    ("gzip-mtime", {"gzip_mtime": 1700000000}),
                    ("gzip-fname", {"gzip_filename": "source-and-notices.tar"}),
                    ("gzip-trailing", {"trailing": b"junk"}),
                ):
                    with self.subTest(nondeterministic=label):
                        bad_gz = root / f"{label}.tar.gz"
                        write_custom_targz(bad_gz, canonical_members(), **kwargs)
                        with self.assertRaises(ValueError):
                            companion.verify(bad_gz, expected_pins=pins)

                # 9. Reordered tar members
                reordered = root / "reordered.tar.gz"
                write_custom_targz(reordered, list(reversed(canonical_members())))
                with self.assertRaises(ValueError):
                    companion.verify(reordered, expected_pins=pins)

                # 10. Symlink as archive path itself
                valid_dir = root / "valid-out"
                valid_dir.mkdir(mode=0o700)
                valid = valid_dir / "source-and-notices.tar.gz"
                companion.build(valid, pins, input_dir=inputs)
                archive_link = root / "link.tar.gz"
                archive_link.symlink_to(valid)
                with self.assertRaises(ValueError):
                    companion.verify(archive_link, expected_pins=pins)

            # 11. CLI verify returns nonzero on tampered archive
            cli_copy = make_fixture_cli_copy(root, pins)
            cli_bad = subprocess.run(
                [sys.executable, str(cli_copy), "verify",
                 "--archive", str(tampered_member),
                 "--pins-json", json.dumps(pins)],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(cli_bad.returncode, 0)

    def test_build_refuses_non_private_output_existing_output_and_same_dir(self):
        companion = load_companion()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = root / "inputs"
            _, pins = make_fixture_files(inputs)
            inputs.chmod(0o700)

            with patched_repo_pins(companion, pins):
                public_out = root / "public"
                public_out.mkdir(mode=0o755)
                with self.assertRaises(ValueError):
                    companion.build(public_out / "source-and-notices.tar.gz", pins, input_dir=inputs)
                self.assertEqual(list(public_out.iterdir()), [])

                with self.assertRaises(ValueError):
                    companion.build(inputs / "source-and-notices.tar.gz", pins, input_dir=inputs)
                self.assertFalse((inputs / "source-and-notices.tar.gz").exists())

                private_out = root / "private"
                private_out.mkdir(mode=0o700)
                existing = private_out / "source-and-notices.tar.gz"
                existing.write_bytes(b"keep-existing")
                with self.assertRaises(FileExistsError):
                    companion.build(existing, pins, input_dir=inputs)
                self.assertEqual(existing.read_bytes(), b"keep-existing")

    def test_generated_companion_integrates_with_local_candidate_assembly_and_packing(self):
        companion = load_companion()
        receipt_module = load("module-receipt.py")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            notice_inputs = root / "companion-inputs"
            _, pins = make_fixture_files(notice_inputs)
            stage = root / "stage"
            stage.mkdir(mode=0o700)
            companion_archive = stage / "source-and-notices.tar.gz"
            with patched_repo_pins(companion, pins):
                companion_report = companion.build(companion_archive, pins, input_dir=notice_inputs)
                self.assertEqual(companion.verify(companion_archive, expected_pins=pins), companion_report)

            for name in assemble.FILES:
                if name != "source-and-notices.tar.gz":
                    (stage / name).write_bytes(("payload:" + name).encode())
            producer = {
                "repository": "luminusOS/hardware-support",
                "commit": "a" * 40,
                "workflow": ".github/workflows/nvidia-open-candidate.yml",
                "run_id": 42,
                "attempt": 1,
            }
            target = {
                "version": "45.abcdef012345",
                "manifest": "sha256:" + "b" * 64,
                "architecture": "x86_64",
                "kernel": "7.3.6-300.fc45.x86_64",
                "kernel_devel_sha256": "c" * 64,
            }
            tools = make_modinfo_stub(root / "tools", target["kernel"])
            with patch.dict(os.environ, {"PATH": f"{tools}:{os.environ['PATH']}"}):
                receipt_module.create(json.dumps(target), stage)
            out = root / "out"
            out.mkdir(mode=0o700)
            candidate = assemble.assemble(
                str(out),
                producer,
                target,
                [f"{name}={stage / name}" for name in assemble.FILES],
                module_receipt=str(stage / "module-receipt.json"),
            )
            packed = out / "candidate.tar"
            pack_report = packer.pack(candidate, packed)
            checked = check_candidate(packed, producer, target)
            self.assertEqual(checked["sha256"], pack_report["archive_sha256"])


if __name__ == "__main__":
    unittest.main()
