import base64
import hashlib
import importlib.util
import io
import json
import os
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from argparse import Namespace
from contextlib import redirect_stderr
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "bin/handoff-candidate.py"


class HandoffTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()
        self.inputs = {}
        for name in ("source", "rpm", "runtime", "firmware", "license", "ack", "gpu", "copying"):
            path = self.root / name
            path.write_bytes(name.encode())
            self.inputs[name] = path
        self.target = json.dumps({
            "version": "45.0123456789ab",
            "manifest": "sha256:" + "a" * 64,
            "architecture": "x86_64",
            "kernel": "test.x86_64",
            "kernel_devel_sha256": hashlib.sha256(b"rpm").hexdigest(),
        }, sort_keys=True, separators=(",", ":"))
        self.producer = json.dumps({
            "repository": "luminusos/hardware-support", "commit": "a" * 40,
            "workflow": ".github/workflows/test.yml", "run_id": 1, "attempt": 1,
        })
        self.log = self.root / "log"
        self.stub = self.root / "stub.py"
        self.stub.write_text("""\
import hashlib, json, os, pathlib, sys
stage = pathlib.Path(sys.argv[0]).stem
args = sys.argv[1:]
root = pathlib.Path(__file__).parent
with (root / 'log').open('a') as f:
    f.write(json.dumps([stage, args, sorted(os.environ)]) + '\\n')
assert pathlib.Path.cwd().stat().st_mode & 0o777 == 0o700
assert os.environ['TMPDIR'] == str(pathlib.Path.cwd())
assert os.environ['HOME'] == str(pathlib.Path.cwd())
if (root / ('fail-' + stage)).exists():
    print('secret-test-token', file=sys.stderr)
    sys.exit(7)
if stage == 'build':
    out = pathlib.Path(args[2]) / 'modules'
    out.mkdir()
    for n in ('nvidia.ko', 'nvidia-drm.ko', 'nvidia-modeset.ko', 'nvidia-uvm.ko', 'module-receipt.json'):
        (out / n).write_bytes(b'x')
    print(out)
elif stage == 'notices':
    pathlib.Path(args[args.index('--output')+1]).write_bytes(b'notices')
elif stage == 'assemble':
    out = pathlib.Path(args[args.index('--output')+1]) / 'candidate'
    out.mkdir()
    print(out)
elif stage == 'pack':
    pathlib.Path(args[args.index('--output')+1]).write_bytes(b'archive')
elif stage == 'relay':
    data = pathlib.Path(args[0]).read_bytes()
    receipt = {'archive_sha256': hashlib.sha256(data).hexdigest(), 'archive_size': len(data),
               'archive_key': 'candidates/1/2/3/candidate.tar',
               'receipt_key': 'candidates/1/2/3/receipt.json'}
    override = root / 'receipt.json'
    if override.exists():
        receipt = json.loads(override.read_text())
    print(json.dumps(receipt))
""")
        for name in ("build", "notices", "assemble", "pack", "relay"):
            (self.root / (name + ".py")).write_text(self.stub.read_text())
        self.env = os.environ | {
            "ACTIONS_ID_TOKEN_REQUEST_URL": "https://example.invalid/token",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "secret-test-token",
            "GITHUB_TOKEN": "forbidden-secret", "AWS_SECRET_ACCESS_KEY": "aws-secret",
            "CUSTOM_SECRET": "custom-secret",
            "TMPDIR": str(self.scratch), "PYTHONDONTWRITEBYTECODE": "1",
        }

    def command(self):
        args = [sys.executable, str(SCRIPT), "--target-json", self.target,
                "--producer", self.producer, "--pins-json", "{}",
                "--relay-url", "https://example.invalid", "--audience", "test",
                "--shutdown-timeout", "0.2"]
        for flag, name in (("source-archive", "source"), ("kernel-devel-rpm", "rpm"),
                           ("runtime-archive", "runtime"), ("firmware-archive", "firmware"),
                           ("nvidia-license", "license"), ("nvidia-acknowledgements", "ack"),
                           ("nvidia-supported-gpus-license", "gpu"), ("kernel-open-copying", "copying")):
            args += ["--" + flag, str(self.inputs[name])]
        for stage in ("build", "notices", "assemble", "pack", "relay"):
            args += ["--" + stage + "-script", str(self.root / (stage + ".py"))]
        return args

    def invoke(self):
        return subprocess.run(self.command(), env=self.env, capture_output=True, text=True, timeout=20)

    def records(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_happy_path_is_private(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["archive_key"], "candidates/1/2/3/candidate.tar")
        self.assertEqual(json.loads(result.stdout)["receipt_key"], "candidates/1/2/3/receipt.json")
        records = self.records()
        self.assertEqual([r[0] for r in records], ["build", "notices", "assemble", "pack", "relay"])
        self.assertEqual(records[0][1][-2:], ["--target-json", self.target])
        self.assertEqual(records[1][1].count("--file"), 5)
        self.assertIn("--producer", records[2][1])
        self.assertIn("--module-receipt", records[2][1])
        self.assertIn("--candidate", records[3][1])
        self.assertEqual(records[4][1][-4:], ["--relay-url", "https://example.invalid",
                                             "--audience", "test"])
        for index, (_, _, env) in enumerate(records):
            self.assertEqual("ACTIONS_ID_TOKEN_REQUEST_TOKEN" in env, index == 4)
            self.assertEqual("ACTIONS_ID_TOKEN_REQUEST_URL" in env, index == 4)
            self.assertNotIn("GITHUB_TOKEN", env)
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)
            self.assertNotIn("CUSTOM_SECRET", env)
        self.assertNotIn("secret-test-token", result.stdout + result.stderr)
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_dry_run_builds_without_credentials_or_relay(self):
        command = self.command()
        for flag in ("--relay-url", "--audience"):
            index = command.index(flag)
            del command[index:index + 2]
        command.append("--dry-run")
        env = {k: v for k, v in self.env.items() if not k.startswith("ACTIONS_ID_TOKEN_")}
        result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "archive_sha256": hashlib.sha256(b"archive").hexdigest(),
            "archive_size": len(b"archive"),
        })
        self.assertEqual([r[0] for r in self.records()], ["build", "notices", "assemble", "pack"])
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_dry_run_output_archive(self):
        output = self.root / "candidate.tar"
        result = subprocess.run(self.command() + ["--dry-run", "--output-archive", str(output)],
                                env=self.env, capture_output=True, text=True, timeout=20, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(hashlib.sha256(output.read_bytes()).hexdigest(),
                         json.loads(result.stdout)["archive_sha256"])
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_dry_run_output_archive_relative_path(self):
        (self.root / "output").mkdir()
        result = subprocess.run(self.command() + ["--dry-run", "--output-archive", "output/candidate.tar"],
                                cwd=self.root, env=self.env, capture_output=True, text=True,
                                timeout=20, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        output = self.root / "output" / "candidate.tar"
        self.assertEqual(hashlib.sha256(output.read_bytes()).hexdigest(),
                         json.loads(result.stdout)["archive_sha256"])
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_output_archive_rejects_invalid_destinations(self):
        output = self.root / "candidate.tar"
        result = subprocess.run(self.command() + ["--output-archive", str(output)],
                                env=self.env, capture_output=True, text=True, timeout=20, check=False)
        self.assertNotEqual(result.returncode, 0)
        for kind in ("existing", "symlink", "parent-symlink"):
            with self.subTest(kind=kind):
                output.unlink(missing_ok=True)
                dest = output
                if kind == "existing":
                    output.write_bytes(b"existing")
                elif kind == "symlink":
                    output.symlink_to(self.root / "missing")
                else:
                    parent = self.root / "parent"
                    parent.symlink_to(self.root, target_is_directory=True)
                    dest = parent / "other.tar"
                result = subprocess.run(self.command() + ["--dry-run", "--output-archive", str(dest)],
                                        env=self.env, capture_output=True, text=True, timeout=20,
                                        check=False)
                self.assertNotEqual(result.returncode, 0)
                if kind == "existing":
                    self.assertEqual(output.read_bytes(), b"existing")
                elif kind == "symlink":
                    self.assertTrue(output.is_symlink())
                self.assertEqual(list(self.scratch.iterdir()), [])

    def test_output_archive_race_does_not_overwrite_or_leave_temporary_file(self):
        spec = importlib.util.spec_from_file_location("handoff_race", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        archive = self.root / "source.tar"
        archive.write_bytes(b"archive")
        output = self.root / "output.tar"
        summary = {"archive_sha256": hashlib.sha256(b"archive").hexdigest(), "archive_size": 7}

        def concurrent_create(*args, **kwargs):
            output.write_bytes(b"other")
            raise FileExistsError()

        with mock.patch.object(module.os, "link", side_effect=concurrent_create), \
                self.assertRaises(FileExistsError):
            module.save_archive(archive, output, summary, lambda: None)
        self.assertEqual(output.read_bytes(), b"other")
        self.assertEqual(list(self.root.glob(".handoff-*")), [])

    def test_output_archive_rejects_symlink_in_non_immediate_ancestor(self):
        actual = self.root / "actual"
        (actual / "child").mkdir(parents=True)
        link = self.root / "link"
        link.symlink_to(actual, target_is_directory=True)
        output = link / "child" / "archive.tar"
        result = subprocess.run(self.command() + ["--dry-run", "--output-archive", str(output)],
                                env=self.env, capture_output=True, text=True, timeout=20, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list((actual / "child").iterdir()), [])
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_output_archive_rejects_dot_components_and_empty_path(self):
        for output in ("", ".", "..", str(self.root) + "/./archive.tar",
                       str(self.root) + "/../archive.tar", str(self.root) + "/"):
            with self.subTest(output=output):
                result = subprocess.run(self.command() + ["--dry-run", "--output-archive", output],
                                        env=self.env, capture_output=True, text=True,
                                        timeout=20, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(list(self.scratch.iterdir()), [])

    def test_rejects_invalid_relay_keys(self):
        receipt = {"archive_sha256": hashlib.sha256(b"archive").hexdigest(),
                   "archive_size": len(b"archive"),
                   "archive_key": "candidates/1/2/3/candidate.tar",
                   "receipt_key": "candidates/1/2/3/receipt.json"}
        for key, value in (("archive_key", None), ("receipt_key", None),
                           ("archive_key", "bad"), ("receipt_key", "bad"),
                           ("receipt_key", "candidates/1/2/4/receipt.json")):
            with self.subTest(key=key, value=value):
                modified = receipt.copy()
                if value is None:
                    del modified[key]
                else:
                    modified[key] = value
                (self.root / "receipt.json").write_text(json.dumps(modified))
                result = self.invoke()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(list(self.scratch.iterdir()), [])

    def test_normal_mode_requires_relay_url_at_parse_time(self):
        command = self.command()
        index = command.index("--relay-url")
        del command[index:index + 2]
        command[command.index("--target-json") + 1] = "invalid"
        result = subprocess.run(command, env=self.env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("--relay-url", result.stderr)
        self.assertEqual(self.records(), [])
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_normal_mode_requires_audience_at_parse_time(self):
        command = self.command()
        index = command.index("--audience")
        del command[index:index + 2]
        command[command.index("--target-json") + 1] = "invalid"
        result = subprocess.run(command, env=self.env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("--audience", result.stderr)
        self.assertEqual(self.records(), [])
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_dry_run_stage_failure_cleans_without_leaking(self):
        command = self.command() + ["--dry-run"]
        env = {k: v for k, v in self.env.items() if not k.startswith("ACTIONS_ID_TOKEN_")}
        for stage in ("build", "notices", "assemble", "pack"):
            with self.subTest(stage=stage):
                self.log.unlink(missing_ok=True)
                marker = self.root / ("fail-" + stage)
                marker.touch()
                result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=20)
                marker.unlink()
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("secret-test-token", result.stdout + result.stderr)
                self.assertNotIn("forbidden-secret", result.stdout + result.stderr)
                self.assertNotIn("relay", [r[0] for r in self.records()])
                self.assertEqual(list(self.scratch.iterdir()), [])

    def test_dry_run_sigterm_cleans_without_leaking(self):
        (self.root / "build.py").write_text("""\
import pathlib, time
pathlib.Path(__file__).with_name('started').touch()
time.sleep(60)
""")
        env = {k: v for k, v in self.env.items() if not k.startswith("ACTIONS_ID_TOKEN_")}
        proc = subprocess.Popen(self.command() + ["--dry-run"], env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 10
            while not (self.root / "started").exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue((self.root / "started").exists())
            proc.send_signal(signal.SIGTERM)
            stdout, stderr = proc.communicate(timeout=10)
            self.assertEqual(proc.returncode, 143)
            self.assertNotIn("secret-test-token", stdout + stderr)
            self.assertNotIn("forbidden-secret", stdout + stderr)
            self.assertEqual(self.records(), [])
            self.assertEqual(list(self.scratch.iterdir()), [])
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def test_rpm_mismatch_fails_before_build(self):
        self.inputs["rpm"].write_bytes(b"changed")
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.records(), [])
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_each_stage_failure_cleans(self):
        for stage in ("build", "notices", "assemble", "pack", "relay"):
            with self.subTest(stage=stage):
                self.log.unlink(missing_ok=True)
                marker = self.root / ("fail-" + stage)
                marker.touch()
                result = self.invoke()
                marker.unlink()
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("secret-test-token", result.stdout + result.stderr)
                self.assertEqual(list(self.scratch.iterdir()), [])

    def test_symlink_and_fifo_are_rejected(self):
        for name in self.inputs:
            for kind in ("symlink", "fifo"):
                with self.subTest(name=name, kind=kind):
                    path = self.inputs[name]
                    path.unlink()
                    if kind == "symlink":
                        path.symlink_to(self.root / "stub.py")
                    else:
                        os.mkfifo(path)
                    self.assertNotEqual(self.invoke().returncode, 0)
                    self.assertEqual(self.records(), [])
                    path.unlink()
                    path.write_bytes(name.encode())

    def test_sigterm_kills_resistant_process_group_and_cleans(self):
        build = self.root / "build.py"
        build.write_text("""\
import os, pathlib, signal, subprocess, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
p = subprocess.Popen([sys.executable, '-c',
    'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'])
pathlib.Path(__file__).with_name('pids').write_text(f'{os.getpid()} {p.pid}')
time.sleep(60)
""")
        proc = subprocess.Popen(self.command(), env=self.env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 10
            while not (self.root / "pids").exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue((self.root / "pids").exists())
            parent, child = map(int, (self.root / "pids").read_text().split())
            time.sleep(0.2)
            proc.send_signal(signal.SIGTERM)
            stdout, stderr = proc.communicate(timeout=10)
            self.assertEqual(proc.returncode, 143)
            self.assertNotIn("secret-test-token", stdout + stderr)
            self.assertEqual(list(self.scratch.iterdir()), [])
            for pid in (parent, child):
                status = Path(f"/proc/{pid}/stat")
                if status.exists():
                    self.assertEqual(status.read_text().split()[2], "Z")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def test_cleanup_failure_preserves_primary_and_restores_handler(self):
        spec = importlib.util.spec_from_file_location("handoff_candidate", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        values = dict(zip((arg[2:].replace("-", "_") for arg in self.command()[2::2]),
                          self.command()[3::2]))
        values["timeout"] = 20.0
        values["shutdown_timeout"] = 0.2
        args = Namespace(**values)
        (self.root / "fail-build").touch()
        original = signal.getsignal(signal.SIGTERM)
        real_rmtree = module.shutil.rmtree
        created = []

        def fail_cleanup(path):
            created.append(path)
            raise OSError("cleanup failure")

        try:
            stderr = io.StringIO()
            with mock.patch.dict(os.environ, self.env, clear=True), \
                    mock.patch.object(module.tempfile, "tempdir", str(self.scratch)), \
                    mock.patch.object(module.shutil, "rmtree", side_effect=fail_cleanup), \
                    redirect_stderr(stderr):
                with self.assertRaisesRegex(module.HandoffError, "build failed") as caught:
                    module.run(args)
            self.assertIn("build failed", str(caught.exception))
            self.assertIn("scratch cleanup failed", stderr.getvalue())
            self.assertIs(signal.getsignal(signal.SIGTERM), original)
        finally:
            for path in created:
                real_rmtree(path)

    def test_snapshot_rejects_oversized_file_before_copy_and_during_stream(self):
        spec = importlib.util.spec_from_file_location("handoff_limits", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source = self.root / "large"
        source.write_bytes(b"x" * 20)
        dest = self.root / "copy"
        with self.assertRaisesRegex(module.HandoffError, "size"):
            module.snapshot(source, dest, lambda: None, limit=10)
        self.assertFalse(dest.exists())
        real_fstat = os.fstat

        def understated(fd):
            info = real_fstat(fd)
            values = list(info)
            values[6] = 5
            return os.stat_result(values)

        with mock.patch.object(module.os, "fstat", side_effect=understated):
            with self.assertRaisesRegex(module.HandoffError, "size"):
                module.snapshot(source, dest, lambda: None, limit=10)
        self.assertLessEqual(dest.stat().st_size, 10)

    def test_real_stage_contract_with_local_relay(self):
        bin_dir = SCRIPT.parent
        notices = {
            "NVIDIA-LICENSE": self.inputs["license"],
            "NVIDIA-acknowledgements.html": self.inputs["ack"],
            "NVIDIA-supported-gpus-LICENSE": self.inputs["gpu"],
            "kernel-open-COPYING": self.inputs["copying"],
            "open-gpu-kernel-modules-620.70.06.tar.gz": self.inputs["source"],
        }
        pins = {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in notices.items()}
        requests = []
        uploaded = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def respond(self, value, status=200):
                data = json.dumps(value).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                requests.append(("oidc", self.path))
                if self.headers.get("Authorization") != "Bearer secret-test-token":
                    self.respond({}, 403)
                    return
                payload = base64.urlsafe_b64encode(b'{"jti":"fixture-1"}').rstrip(b"=").decode()
                self.respond({"value": "header." + payload + ".signature"})

            def do_PUT(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                uploaded.append(body)
                requests.append(("upload", self.path))
                self.respond({"archive_sha256": hashlib.sha256(body).hexdigest(),
                              "archive_size": len(body),
                              "archive_key": "candidates/1/2/3/candidate.tar",
                              "receipt_key": "candidates/1/2/3/receipt.json"}, 201)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]

        build = self.root / "build.py"
        build.write_text(f"""\
import pathlib, subprocess, sys
out = pathlib.Path(sys.argv[3]) / 'modules'
out.mkdir()
for n in ('nvidia.ko', 'nvidia-drm.ko', 'nvidia-modeset.ko', 'nvidia-uvm.ko'):
    (out / n).write_bytes(('unsigned-' + n).encode())
subprocess.run([sys.executable, {str(bin_dir / 'module-receipt.py')!r},
                sys.argv[5], str(out)], check=True)
print(out)
""")
        modinfo = self.root / "modinfo"
        modinfo.write_text("""\
#!/bin/sh
case "$2" in
  signer) echo '' ;;
  vermagic) echo 'test.x86_64 SMP' ;;
  version) echo '620.70.06' ;;
esac
""")
        modinfo.chmod(0o755)
        self.env["PATH"] = str(self.root) + os.pathsep + self.env.get("PATH", "/usr/bin:/bin")
        wrapper = self.root / "notices.py"
        wrapper.write_text(f"""\
import importlib.util
spec = importlib.util.spec_from_file_location('real_notices', {str(bin_dir / 'source-and-notices.py')!r})
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
m.repo_pins = lambda: {{"NVIDIA-LICENSE": {pins['NVIDIA-LICENSE']!r},
    m.SOURCE_ARCHIVE: {pins['open-gpu-kernel-modules-620.70.06.tar.gz']!r}}}
m.main(standalone=True)
""")
        relay = self.root / "relay.py"
        relay.write_text(f"""\
import importlib.util, sys
spec = importlib.util.spec_from_file_location('real_relay', {str(bin_dir / 'relay-upload.py')!r})
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
request = m.request
def local_request(origin, *args):
    assert origin[1:] == ('127.0.0.1', {port})
    return request(('http', origin[1], origin[2]), *args)
m.request = local_request
sys.argv.append('--allow-local-http')
sys.exit(m.main())
""")
        command = self.command()
        def replace(flag, value):
            command[command.index(flag) + 1] = value
        replace("--pins-json", json.dumps(pins))
        replace("--assemble-script", str(bin_dir / "assemble-local-candidate.py"))
        replace("--pack-script", str(bin_dir / "pack-local-candidate.py"))
        replace("--relay-url", f"http://127.0.0.1:{port}")
        self.env["ACTIONS_ID_TOKEN_REQUEST_URL"] = f"https://127.0.0.1:{port}/oidc"
        result = subprocess.run(command, env=self.env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([item[0] for item in requests], ["oidc", "upload"])
        self.assertEqual(requests[1][1], "/v1/candidates")
        self.assertGreater(json.loads(result.stdout)["archive_size"], 0)
        self.assertIn("audience=test", requests[0][1])
        with tarfile.open(fileobj=io.BytesIO(uploaded[0]), mode="r:") as archive:
            manifest = json.load(archive.extractfile("candidate.json"))
            self.assertEqual(manifest["target"], json.loads(self.target))
            self.assertEqual(manifest["producer"], json.loads(self.producer))
            self.assertEqual(set(manifest["files"]), set(archive.getnames()) - {"candidate.json"})
        self.assertNotIn("secret-test-token", result.stdout + result.stderr)
        self.assertEqual(list(self.scratch.iterdir()), [])
