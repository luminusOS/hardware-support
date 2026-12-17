import unittest
from pathlib import Path

import yaml

WORKFLOW = Path(__file__).resolve().parents[1] / "workflows/feature-handoff.yml"


class FeatureWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.source = WORKFLOW.read_text()
        self.workflow = yaml.load(self.source, Loader=yaml.BaseLoader)
        self.preview = self.workflow["jobs"]["preview"]
        self.handoff = self.workflow["jobs"]["handoff"]

    def test_only_a_manual_dispatch_from_canonical_main_can_request_transfer(self):
        self.assertEqual(set(self.workflow["on"]), {"workflow_dispatch"})
        inputs = self.workflow["on"]["workflow_dispatch"]["inputs"]
        self.assertEqual(set(inputs), {"feature_id", "target_json", "dry_run"})
        self.assertEqual(inputs["dry_run"]["default"], "true")
        self.assertEqual(inputs["dry_run"]["type"], "boolean")
        self.assertEqual(self.workflow["permissions"], {})
        self.assertEqual(set(self.workflow["jobs"]), {"preview", "handoff"})
        guard = (
            "github.repository == 'luminusOS/system-extensions' && "
            "github.repository_id == '1474434141' && github.ref == 'refs/heads/main' && "
            "github.event_name == 'workflow_dispatch' && inputs.dry_run"
        )
        self.assertEqual(self.preview["if"], guard)
        self.assertEqual(self.handoff["if"], guard + " == false")
        self.assertEqual(self.preview["permissions"], {"contents": "read"})
        self.assertEqual(
            self.handoff["permissions"],
            {
                "contents": "read",
                "id-token": "write",
                "attestations": "write",
            },
        )

    def test_build_and_cleanup_are_shared_and_no_candidate_becomes_an_artifact(self):
        checkout, build, cleanup = self.preview["steps"]
        self.assertRegex(checkout["uses"], r"^actions/checkout@[0-9a-f]{40}$")
        self.assertEqual(checkout["with"]["persist-credentials"], "false")
        self.assertEqual(build["run"], "python3 -I -B scripts/feature-handoff.py build")
        self.assertEqual(cleanup["if"], "always()")
        for step in (build, cleanup):
            for key in ("ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"):
                self.assertEqual(step["env"][key], "")
        steps = self.handoff["steps"]
        self.assertEqual([*steps[:2], steps[-1]], self.preview["steps"])
        attest, verify, upload = steps[2:-1]
        self.assertRegex(attest["uses"], r"^actions/attest@[0-9a-f]{40}$")
        self.assertEqual(
            attest["with"],
            {
                "subject-name": "declaration.json",
                "subject-digest": "${{ steps.build.outputs.digest }}",
                "push-to-registry": "false",
                "create-storage-record": "false",
                "show-summary": "false",
            },
        )
        self.assertIn("gh attestation verify", verify["run"])
        self.assertIn("--deny-self-hosted-runners", verify["run"])
        self.assertIn(
            "--signer-workflow luminusOS/system-extensions/.github/workflows/feature-handoff.yml",
            verify["run"],
        )
        self.assertEqual(upload["env"]["BUNDLE"], verify["env"]["BUNDLE"])
        self.assertEqual(upload["env"]["DECLARATION_DIGEST"], attest["with"]["subject-digest"])
        self.assertEqual(upload["env"]["FEATURE_RELAY_URL"], "${{ vars.FEATURE_RELAY_URL }}")
        self.assertEqual(
            upload["env"]["FEATURE_RELAY_AUDIENCE"], "${{ vars.FEATURE_RELAY_AUDIENCE }}"
        )
        self.assertNotRegex(self.source, r"secrets\.|upload-artifact|actions/cache|AWS_|R2_")
        self.assertTrue(all("${{" not in step.get("run", "") for step in steps))
