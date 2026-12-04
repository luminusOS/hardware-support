import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

from test_assemble_local_candidate import ENTRY, MODULES, PRODUCER, TARGET


class BoundBuildAssemblyTests(unittest.TestCase):
    def test_sigterm_during_creation_and_repeated_during_cleanup(self):
        program = textwrap.dedent("""
            import importlib.util, os, signal, sys, time
            from pathlib import Path

            spec = importlib.util.spec_from_file_location("receipt", sys.argv[1])
            receipt = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(receipt)
            root = Path(sys.argv[2])
            phase = sys.argv[3]
            def sentinel(signum, frame):
                raise AssertionError("previous handler invoked prematurely")
            signal.signal(signal.SIGTERM, sentinel)

            original_mkdtemp = receipt.tempfile.mkdtemp
            def mkdtemp(*args, **kwargs):
                path = original_mkdtemp(*args, **kwargs)
                if phase == "creation":
                    (root / "ready").touch()
                    while not (root / "continue").exists():
                        time.sleep(0.01)
                return path
            receipt.tempfile.mkdtemp = mkdtemp

            original_write = receipt.os.write
            def write(fd, data):
                count = original_write(fd, data)
                try:
                    path = os.readlink("/proc/self/fd/" + str(fd))
                except OSError:
                    return count
                if phase == "cleanup" and "/module-receipt-" in path and path.endswith("/nvidia.ko"):
                    (root / "ready").touch()
                    while True:
                        time.sleep(0.01)
                return count
            receipt.os.write = write

            original_rmtree = receipt.shutil.rmtree
            def rmtree(path, *args, **kwargs):
                if phase == "cleanup":
                    (root / "cleaning").touch()
                    while not (root / "continue").exists():
                        time.sleep(0.01)
                return original_rmtree(path, *args, **kwargs)
            receipt.shutil.rmtree = rmtree
            try:
                receipt.create(sys.argv[4], root / "modules")
            except SystemExit as error:
                assert signal.getsignal(signal.SIGTERM) is sentinel, "handler not restored"
                assert error.code == 143, error.code
                sys.exit(143)
            raise AssertionError("cancelled operation returned normally")
        """)
        for phase in ("creation", "cleanup"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                private = root / "private"
                private.mkdir()
                modules = root / "modules"
                modules.mkdir()
                (modules / "nvidia.ko").write_bytes(b"module")
                env = os.environ | {"TMPDIR": str(private), "PYTHONDONTWRITEBYTECODE": "1"}
                process = subprocess.Popen(
                    [sys.executable, "-c", program, str(ENTRY.with_name("module-receipt.py")),
                     str(root), phase, json.dumps(TARGET)],
                    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                try:
                    def wait_for(name):
                        deadline = time.monotonic() + 10
                        while not (root / name).exists() and process.poll() is None and time.monotonic() < deadline:
                            time.sleep(0.01)
                        self.assertTrue((root / name).exists(), f"subprocess did not reach {name}")

                    wait_for("ready")
                    if phase == "cleanup":
                        self.assertEqual(len(list(private.glob("module-receipt-*/nvidia.ko"))), 1)
                    process.send_signal(signal.SIGTERM)
                    if phase == "cleanup":
                        wait_for("cleaning")
                        process.send_signal(signal.SIGTERM)
                    (root / "continue").touch()
                    stdout, stderr = process.communicate(timeout=10)
                    self.assertEqual(process.returncode, 143, stdout + stderr)
                    self.assertEqual(list(private.iterdir()), [])
                    self.assertFalse((modules / "module-receipt.json").exists())
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.communicate(timeout=5)

    def test_receipt_restores_sigterm_handler_after_common_error(self):
        program = textwrap.dedent("""
            import importlib.util, signal, sys
            spec = importlib.util.spec_from_file_location("receipt", sys.argv[1])
            receipt = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(receipt)
            def sentinel(signum, frame):
                pass
            signal.signal(signal.SIGTERM, sentinel)
            try:
                receipt.create(sys.argv[2], sys.argv[3])
            except ValueError:
                assert signal.getsignal(signal.SIGTERM) is sentinel
            else:
                raise AssertionError("missing module was accepted")
        """)
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(
                [sys.executable, "-c", program, str(ENTRY.with_name("module-receipt.py")),
                 json.dumps(TARGET), tmp],
                env=os.environ | {"TMPDIR": tmp, "PYTHONDONTWRITEBYTECODE": "1"},
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_receipt_rejects_unpinned_driver_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tools = root / "tools"
            self.make_build_stubs(tools)
            (tools / "modinfo").write_text(
                '#!/bin/sh\ncase "$2" in vermagic) echo "$TEST_KERNEL SMP";; '
                'version) echo 999.0.0;; signer) :;; esac\n'
            )
            modules = root / "modules"
            modules.mkdir()
            for name in MODULES:
                (modules / name).write_bytes(b"module")
            env = os.environ | {"PATH": f"{tools}:{os.environ['PATH']}",
                                "TEST_KERNEL": TARGET["kernel"]}
            script = ENTRY.with_name("module-receipt.py")
            result = subprocess.run(
                [sys.executable, str(script), "--driver-version", "999.0.0",
                 json.dumps(TARGET), str(modules)], env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0, result.stderr)
            self.assertFalse((modules / "module-receipt.json").exists())

            api = subprocess.run(
                [sys.executable, "-c",
                 "import importlib.util,sys; s=importlib.util.spec_from_file_location('receipt',sys.argv[1]); "
                 "m=importlib.util.module_from_spec(s); s.loader.exec_module(m); "
                 "m.create(sys.argv[2],sys.argv[3],expected_version='999.0.0')",
                 str(script), json.dumps(TARGET), str(modules)],
                env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(api.returncode, 0, api.stderr)
            self.assertFalse((modules / "module-receipt.json").exists())

    def test_sigterm_cleans_private_copy_during_copy_and_modinfo(self):
        for phase in ("copy", "modinfo"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                tools = root / "tools"
                self.make_build_stubs(tools)
                modules = root / "modules"
                modules.mkdir()
                for name in MODULES:
                    (modules / name).write_bytes(b"module")
                private = root / "private"
                private.mkdir()
                marker = root / "ready"
                if phase == "copy":
                    (root / "sitecustomize.py").write_text(
                        "import os,signal\n"
                        "_write=os.write\n"
                        "def write(fd,data):\n"
                        " n=_write(fd,data)\n"
                        " try: path=os.readlink('/proc/self/fd/'+str(fd))\n"
                        " except OSError: return n\n"
                        " if '/module-receipt-' in path and path.endswith('/nvidia.ko'):\n"
                        "  open(os.environ['READY'],'w').close()\n"
                        "  signal.pause()\n"
                        " return n\n"
                        "os.write=write\n"
                    )
                else:
                    (tools / "modinfo").write_text(
                        "#!" + sys.executable + "\n"
                        "import os,signal\n"
                        "p=os.environ['READY']; open(p+'.tmp','w').write(str(os.getpid())); os.rename(p+'.tmp',p)\n"
                        "signal.pause()\n"
                    )
                env = os.environ | {"PATH": f"{tools}:{os.environ['PATH']}",
                                    "TEST_KERNEL": TARGET["kernel"], "TMPDIR": str(private),
                                    "PYTHONPATH": str(root), "READY": str(marker),
                                    "PYTHONDONTWRITEBYTECODE": "1"}
                process = subprocess.Popen(
                    [sys.executable, str(ENTRY.with_name("module-receipt.py")),
                     json.dumps(TARGET), str(modules)],
                    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                child_pid = None
                try:
                    deadline = time.monotonic() + 10
                    while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertTrue(marker.exists(), "subprocess did not reach " + phase)
                    child_pid = int(marker.read_text()) if phase == "modinfo" else None
                    process.send_signal(signal.SIGTERM)
                    process.wait(timeout=5)
                    self.assertNotEqual(process.returncode, 0)
                    self.assertEqual(list(private.iterdir()), [])
                    self.assertFalse((modules / "module-receipt.json").exists())
                    if child_pid is not None:
                        with self.assertRaises(ProcessLookupError):
                            os.kill(child_pid, 0)
                finally:
                    if process.poll() is None:
                        process.kill()
                    if child_pid is not None:
                        try:
                            os.kill(child_pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                    process.communicate(timeout=5)

    def make_build_stubs(self, tools: Path, *, signer: str = "") -> None:
        tools.mkdir()
        signer_cmd = f'echo "{signer}"' if signer else ":"
        stubs = {
            "gcc": "#!/bin/sh\nexit 0\n",
            "g++": "#!/bin/sh\nexit 0\n",
            "sha256sum": '#!/bin/sh\nif [ "$1" = --status ]; then exit 0; fi\nexec /usr/bin/sha256sum "$@"\n',
            "rpm2cpio": "#!/bin/sh\nexit 0\n",
            "cpio": '#!/bin/sh\nmkdir -p "usr/src/kernels/$TEST_KERNEL"; touch "usr/src/kernels/$TEST_KERNEL/Module.symvers"\n',
            "tar": "#!/bin/sh\nmkdir -p open-gpu-kernel-modules-620.70.06; touch open-gpu-kernel-modules-620.70.06/Makefile\n",
            "make": '#!/bin/sh\nmkdir -p "$2/kernel-open"; for m in nvidia nvidia-modeset nvidia-drm nvidia-uvm; do printf "%s" "$m" > "$2/kernel-open/$m.ko"; done\n',
            "modinfo": f'#!/bin/sh\ncase "$2" in vermagic) echo "$TEST_KERNEL SMP";; version) echo 620.70.06;; signer) {signer_cmd};; esac\n',
        }
        for name, script in stubs.items():
            path = tools / name
            path.write_text(script)
            path.chmod(0o755)

    def test_fake_build_output_is_bound_to_assembly(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tools = root / "tools"
            self.make_build_stubs(tools)
            source = root / "source"
            source.write_bytes(b"fake source")
            rpm = root / "kernel-devel.rpm"
            rpm.write_bytes(b"fake rpm")
            target = TARGET | {"version": "45.abcdef012345",
                               "kernel_devel_sha256": hashlib.sha256(rpm.read_bytes()).hexdigest()}
            scratch = root / "scratch"
            scratch.mkdir(mode=0o700)
            build = subprocess.run(
                ["bash", str(ENTRY.with_name("build-modules.sh")), str(source), str(rpm),
                 str(scratch), "--target-json", json.dumps(target)],
                env=os.environ | {"PATH": f"{tools}:{os.environ['PATH']}",
                                  "TEST_KERNEL": target["kernel"]},
                capture_output=True, text=True,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            modules = Path(build.stdout.strip())
            receipt_path = modules / "module-receipt.json"
            self.assertTrue(receipt_path.is_file())
            receipt = json.loads(receipt_path.read_text())
            self.assertEqual(receipt["schema"], 1)
            self.assertEqual(receipt["target"], target)
            for name in MODULES:
                self.assertEqual(receipt["modules"][name]["signer"], "")
                self.assertEqual(
                    receipt["modules"][name]["sha256"],
                    hashlib.sha256((modules / name).read_bytes()).hexdigest(),
                )
            archives = {}
            for name in ("nvidia-runtime-620.70.06.tar.gz",
                         "nvidia-firmware-ga10x-620.70.06.tar.gz", "source-and-notices.tar.gz"):
                archives[name] = root / name
                archives[name].write_bytes(b"fixture")
            output = root / "output"
            output.mkdir(mode=0o700)
            command = [sys.executable, str(ENTRY), "--output", str(output),
                       "--producer", json.dumps(PRODUCER), "--target", json.dumps(target),
                       "--module-receipt", str(receipt_path)]
            for name in MODULES:
                command += ["--file", f"{name}={modules / name}"]
            for name, path in archives.items():
                command += ["--file", f"{name}={path}"]
            for field, value in (("manifest", "sha256:" + "f" * 64),
                                 ("kernel_devel_sha256", "e" * 64)):
                changed = command.copy()
                changed[changed.index("--target") + 1] = json.dumps(target | {field: value})
                rejected = subprocess.run(changed, capture_output=True, text=True)
                self.assertNotEqual(rejected.returncode, 0)
                self.assertEqual(list(output.iterdir()), [])
            assembled = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(assembled.returncode, 0, assembled.stderr)
            document = json.loads((Path(assembled.stdout.strip()) / "candidate.json").read_text())
            self.assertEqual(document["target"], target)
            for name in MODULES:
                self.assertEqual(document["files"][name]["sha256"],
                                 hashlib.sha256((modules / name).read_bytes()).hexdigest())

    def test_build_refuses_signed_module_without_leaving_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tools = root / "tools"
            self.make_build_stubs(tools, signer="LuminusOS Module Key")
            source = root / "source"
            source.write_bytes(b"fake source")
            rpm = root / "kernel-devel.rpm"
            rpm.write_bytes(b"fake rpm")
            target = TARGET | {"version": "45.abcdef012345",
                               "kernel_devel_sha256": hashlib.sha256(rpm.read_bytes()).hexdigest()}
            scratch = root / "scratch"
            scratch.mkdir(mode=0o700)
            build = subprocess.run(
                ["bash", str(ENTRY.with_name("build-modules.sh")), str(source), str(rpm),
                 str(scratch), "--target-json", json.dumps(target)],
                env=os.environ | {"PATH": f"{tools}:{os.environ['PATH']}",
                                  "TEST_KERNEL": target["kernel"]},
                capture_output=True, text=True,
            )
            self.assertNotEqual(build.returncode, 0)
            self.assertEqual(list(scratch.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
