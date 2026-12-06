import json
import unittest

from candidate_archive_fixture import load


class HandoffInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.helper = load("hosted-handoff-inputs.py")
        cls.notices = load("source-and-notices.py")

    def test_target_rejects_duplicate_keys_and_non_amd64(self):
        target = {
            "version": "45.20261130.0",
            "manifest": "sha256:" + "b" * 64,
            "architecture": "x86_64",
            "kernel": "7.3.6-300.fc45.x86_64",
            "kernel_devel_sha256": "a" * 64,
        }
        self.assertEqual(self.helper.validate_target(json.dumps(target)), target)
        with self.assertRaises(ValueError):
            self.helper.validate_target(json.dumps(target | {"architecture": "aarch64"}))
        with self.assertRaises(ValueError):
            self.helper.validate_target('{"version":"x","version":"y"}')

    def test_kernel_url_is_limited_to_koji_kernel_packages(self):
        self.helper.validate_kernel_url(
            "https://kojipkgs.fedoraproject.org/packages/kernel/7/300/x/kernel-devel.rpm"
        )
        for url in (
            "http://kojipkgs.fedoraproject.org/packages/kernel/x.rpm",
            "https://kojipkgs.fedoraproject.org.evil.test/packages/kernel/x.rpm",
            "https://user@kojipkgs.fedoraproject.org/packages/kernel/x.rpm",
            "https://kojipkgs.fedoraproject.org/packages/kernel/../evil.rpm",
            "https://kojipkgs.fedoraproject.org/packages/kernel/%2e%2e/evil.rpm",
            "https://kojipkgs.fedoraproject.org/packages/kernel/x.rpm?x=1",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                self.helper.validate_kernel_url(url)

    def test_notice_pins_include_repository_pins(self):
        pins = dict.fromkeys(self.notices.PAYLOAD_FILES, "a" * 64)
        pins.update(self.notices.repo_pins())
        self.assertEqual(self.helper.validate_pins(json.dumps(pins)), pins)
        pins["NVIDIA-LICENSE"] = "a" * 64
        with self.assertRaises(ValueError):
            self.helper.validate_pins(json.dumps(pins))

    def test_producer_only_accepts_expected_repository_and_workflow(self):
        env = {
            "GITHUB_REPOSITORY": "luminusOS/hardware-support",
            "GITHUB_WORKFLOW_REF": (
                "luminusOS/hardware-support/.github/workflows/nvidia-open-handoff.yml@refs/heads/main"
            ),
            "GITHUB_SHA": "a" * 40,
            "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "2",
        }
        self.assertEqual(self.helper.producer(env)["run_id"], 123)
        with self.assertRaises(ValueError):
            self.helper.producer(env | {"GITHUB_REPOSITORY": "bad/repo"})
        with self.assertRaises(ValueError):
            self.helper.producer(env | {"GITHUB_WORKFLOW_REF": "bad"})


if __name__ == "__main__":
    unittest.main()
