import hashlib
import re
import subprocess
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/nvidia-open-candidate.yml"
BIN = ROOT / "extensions/nvidia-open/bin"
VENDOR_MANIFEST = BIN.parent / "manifests/nvidia-620.70.06.json"


class HostedWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.source = WORKFLOW.read_text()
        self.workflow = yaml.load(self.source, Loader=yaml.BaseLoader)
        self.job = self.workflow["jobs"]["build"]

    def test_only_manual_canonical_main_with_opt_ins_and_no_repository_variables(self):
        self.assertEqual(self.workflow["on"], {"workflow_dispatch": {"inputs": {
            "vendor_integrity_only": {
                "description": "Run only the pinned vendor launcher integrity check",
                "type": "boolean", "default": "false", "required": "false",
            },
            "compare_extraction": {
                "description": "Compare extraction with and without the preceding module build",
                "type": "boolean", "default": "false", "required": "false",
            },
        }}})
        self.assertEqual(
            self.job["if"], "github.repository_id == '1474434141' && github.ref == 'refs/heads/main'"
        )
        self.assertNotRegex(self.source, r"\bvars\.")

    def test_only_read_scope_and_pinned_nonpersistent_checkout(self):
        self.assertEqual(set(self.workflow), {"name", "on", "permissions", "jobs"})
        self.assertEqual(set(self.workflow["jobs"]), {"build"})
        self.assertEqual(set(self.job), {"if", "runs-on", "timeout-minutes", "permissions", "steps"})
        self.assertEqual(self.workflow["permissions"], {})
        self.assertEqual(self.job["permissions"], {"contents": "read"})
        self.assertEqual(self.job["runs-on"], "ubuntu-24.04")
        self.assertGreater(int(self.job["timeout-minutes"]), 0)
        steps = self.job["steps"]
        actions = [step for step in steps if "uses" in step]
        self.assertEqual(len(actions), 1)
        self.assertRegex(actions[0]["uses"], r"^actions/checkout@[0-9a-f]{40}$")
        self.assertEqual(actions[0]["with"], {"persist-credentials": "false"})

    def test_only_local_recipe_verification_no_export_or_secret_channels(self):
        run_steps = [step for step in self.job["steps"] if "run" in step]
        self.assertEqual(run_steps, [{
            "name": "Verify pinned NVIDIA recipes",
            "shell": "bash",
            "env": {
                "NVIDIA_VENDOR_INTEGRITY_ONLY": "${{ inputs.vendor_integrity_only }}",
                "NVIDIA_COMPARE_EXTRACTION": "${{ inputs.compare_extraction }}",
            },
            "run": "bash extensions/nvidia-open/bin/ci-verify-recipes.sh",
        }])
        self.assertNotRegex(self.source, r"(?i)\b(?:secrets\.|id-token|upload-artifact|download-artifact)\b")
        helper = (BIN / "ci-verify-recipes.sh").read_text()
        self.assertNotRegex(
            helper, r"GITHUB_(?:OUTPUT|ENV|STEP_SUMMARY)|ACTIONS_ID_TOKEN|"
                    r"assemble-local-candidate|pack-local-candidate|candidate\.tar|\bpush\b"
        )
        self.assertRegex(helper, r"docker run .*--network none")
        self.assertIn('--user "$(id -u):$(id -g)"', helper)
        self.assertIn("--security-opt no-new-privileges", helper)
        self.assertIn("> /dev/null 2>&1", helper)
        self.assertIn("trap cleanup EXIT", helper)
        for step in run_steps:
            subprocess.run(["bash", "-n"], input=step["run"], text=True, check=True)

    def test_container_script_shell_syntax(self):
        helper = (BIN / "ci-verify-recipes.sh").read_text()
        command = re.search(r"bash -euo pipefail -c '([^']*)' verify", helper)
        self.assertIsNotNone(command)
        subprocess.run(["bash", "-n"], input=command[1], text=True, check=True)

    def test_vendor_packaging_manifest_bytes_unchanged(self):
        self.assertEqual(hashlib.sha256(VENDOR_MANIFEST.read_bytes()).hexdigest(),
                         "2aa748c20ca152744120ed0b4ec4c6084fffbbc5a5699689d3c48c07307868e1")
