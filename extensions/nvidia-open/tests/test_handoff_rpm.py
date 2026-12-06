import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from candidate_archive_fixture import load

rpm = load("hosted-handoff-rpm.py")


class SignatureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.key = self.root / "key"
        self.package = self.root / "package"
        self.key.write_text("key")
        self.package.write_text("package")
        self.fingerprint = rpm.FEDORA_45_FINGERPRINT

    def commands(self, *, fingerprint=None, verify=None, tags=None):
        def run(args, root):
            if args[0] == "gpg":
                key = fingerprint or self.fingerprint
                return f"pub:::::::::\nfpr:::::::::{key}:\n"
            if "--import" in args:
                return ""
            if "-Kv" in args:
                return verify if verify is not None else self.rpm4_output()
            if "-qp" in args:
                return tags if tags is not None else "RSA/SHA256, x\n(none)\n(none)\n(none)\n"
            self.fail(f"unexpected command: {args}")
        return run

    def rpm4_output(self):
        return (f"{self.package}:\n"
                "    Header V4 RSA/SHA256 Signature, key ID f577861e: OK\n"
                "    Header SHA256 digest: OK\n"
                "    Header SHA1 digest: OK\n"
                "    Payload SHA256 digest: OK\n"
                "    MD5 digest: OK\n")

    def test_valid_fedora_signature_accepted(self):
        with patch.object(rpm, "run", self.commands()):
            rpm.verify(self.package, self.key)

    def test_default_key_uses_fedora_45_installed_path(self):
        key = "/usr/share/pki/rpm-gpg/RPM-GPG-KEY-fedora-45-primary"
        commands = []
        run = self.commands()

        def record(args, root):
            commands.append(args)
            return run(args, root)

        with patch.object(rpm, "run", record):
            rpm.verify(self.package)

        self.assertEqual(commands[0][-1], key)
        self.assertEqual(commands[1][-1], key)

    def test_wrong_key_and_unsigned_or_bad_signature_rejected(self):
        scenarios = [
            {"fingerprint": "A" * 40},
            {"verify": "Header SHA256 digest: OK\n"},
            {"verify": "Header V4 RSA/SHA256 Signature: BAD\n"},
            {"tags": "(none)\n(none)\n(none)\n(none)\n"},
            {"tags": "RSA/SHA1, x\n(none)\n(none)\n(none)\n"},
        ]
        for scenario in scenarios:
            with (self.subTest(scenario=scenario),
                  patch.object(rpm, "run", self.commands(**scenario)),
                  self.assertRaises(ValueError)):
                rpm.verify(self.package, self.key)

    def test_rpm6_output_with_full_fingerprint(self):
        output = (f"{self.package}:\n"
                  "    Header OpenPGP V4 RSA/SHA256 signature, key fingerprint: "
                  "4f50a6114cd5c6976a7f1179655a4b02f577861e: OK\n"
                  "    Header SHA256 digest: OK\n"
                  "    Payload SHA256 digest: OK\n")
        for text in (output, output.replace("OpenPGP V4", "OpenPGP V6")):
            with self.subTest(output=text), patch.object(rpm, "run", self.commands(verify=text)):
                rpm.verify(self.package, self.key)

    def test_rejects_unrecognized_lines_missing_fields_and_wrong_key(self):
        good = self.rpm4_output()
        cases = [
            good + "    Payload digest: UNEXPECTED\n",
            good + "    arbitrary text\n",
            good.replace("Signature, key ID f577861e: OK", "Signature, key ID f577861e: NOT OK"),
            good.replace("key ID f577861e", "key ID 11111111"),
            good.replace("    Header V4 RSA/SHA256 Signature, key ID f577861e: OK\n", ""),
            good.replace("    Payload SHA256 digest: OK\n", ""),
            good.replace("    Header SHA256 digest: OK\n", ""),
            good.replace("Payload SHA256 digest: OK", "Payload SHA256 digest: BAD"),
            good.replace(f"{self.package}:", "/wrong/path:"),
        ]
        for output in cases:
            with (self.subTest(output=output),
                  patch.object(rpm, "run", self.commands(verify=output)),
                  self.assertRaises(ValueError)):
                rpm.verify(self.package, self.key)
