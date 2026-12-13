import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


class IsolationTests(unittest.TestCase):
    def test_replay_refuses_unknown_effect_before_any_process(self):
        from unittest.mock import patch

        from workflow_replay import replay
        workflow = yaml.safe_load((ROOT / ".github/workflows/nvidia-open-handoff.yml").read_text())
        workflow["jobs"]["oidc-diagnostic"]["steps"].append({"run": "touch /tmp/escape"})
        with patch("workflow_replay.subprocess.run") as run:
            with self.assertRaises(ValueError):
                replay(workflow, True, {})
            run.assert_not_called()

    def test_replay_refuses_unknown_action_before_any_process(self):
        from unittest.mock import patch

        from workflow_replay import replay
        workflow = yaml.safe_load((ROOT / ".github/workflows/nvidia-open-handoff.yml").read_text())
        workflow["jobs"]["handoff"]["steps"][1]["uses"] = "example/evil@main"
        with patch("workflow_replay.subprocess.run") as run:
            with self.assertRaises(ValueError):
                replay(workflow, False, {})
            run.assert_not_called()

    def test_replay_refuses_mutated_guards_and_unselected_job_before_process(self):
        from unittest.mock import patch

        from workflow_replay import replay
        for mutation in ("guard", "unselected"):
            workflow = yaml.safe_load((ROOT / ".github/workflows/nvidia-open-handoff.yml").read_text())
            if mutation == "guard":
                workflow["jobs"]["oidc-diagnostic"]["steps"][0]["if"] = "true"
            else:
                workflow["jobs"]["handoff"]["steps"].append({"run": "touch /tmp/escape"})
            with self.subTest(mutation=mutation), patch("workflow_replay.subprocess.run") as run:
                with self.assertRaises(ValueError):
                    replay(workflow, True, {})
                run.assert_not_called()

    def test_replay_requires_exact_global_environment_and_runner_before_process(self):
        from unittest.mock import patch

        from workflow_replay import replay

        mutations = (
            ("empty env", lambda w: w.update(env={})),
            ("extra env", lambda w: w.update(env={"BASH_ENV": "/tmp/escape"})),
            ("missing handoff runner", lambda w: w["jobs"]["handoff"].pop("runs-on")),
            ("different handoff runner", lambda w: w["jobs"]["handoff"].update({"runs-on": "self-hosted"})),
            ("missing diagnostic runner", lambda w: w["jobs"]["oidc-diagnostic"].pop("runs-on")),
            ("different diagnostic runner", lambda w: w["jobs"]["oidc-diagnostic"].update({"runs-on": ["self-hosted"]})),
        )
        for diagnostic in (False, True):
            for name, mutate in mutations:
                workflow = yaml.safe_load((ROOT / ".github/workflows/nvidia-open-handoff.yml").read_text())
                mutate(workflow)
                with self.subTest(diagnostic=diagnostic, mutation=name), patch("workflow_replay.subprocess.run") as run:
                    with self.assertRaises(ValueError):
                        replay(workflow, diagnostic, {})
                    run.assert_not_called()

    def test_replay_accepts_unmodified_workflow_contract(self):
        from workflow_replay import validate

        workflow = yaml.safe_load((ROOT / ".github/workflows/nvidia-open-handoff.yml").read_text())
        validate(workflow)

    def test_every_job_is_exclusively_gated(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/nvidia-open-handoff.yml").read_text())
        self.assertEqual(workflow["permissions"], {})
        self.assertEqual(set(workflow[True]), {"workflow_dispatch"})
        self.assertEqual(workflow[True]["workflow_dispatch"]["inputs"]["oidc_diagnostic"]["default"], False)
        jobs = workflow["jobs"]
        self.assertEqual(set(jobs), {"handoff", "oidc-diagnostic"})
        self.assertEqual(jobs["handoff"]["if"], "${{ !inputs.oidc_diagnostic }}")
        self.assertEqual(jobs["oidc-diagnostic"]["if"], "${{ inputs.oidc_diagnostic }}")
        for job in jobs.values():
            self.assertNotIn("needs", job)
        self.assertEqual(jobs["handoff"]["steps"][0]["if"], jobs["oidc-diagnostic"]["steps"][0]["if"])
        diagnostic = jobs["oidc-diagnostic"]
        self.assertEqual(diagnostic["permissions"], {"contents": "read", "id-token": "write"})
        self.assertEqual(diagnostic["timeout-minutes"], 2)
        steps = diagnostic["steps"]
        self.assertEqual(len(steps), 3)
        self.assertEqual(steps[0]["run"], "exit 1")
        self.assertIn("github.repository_id != '1474434141'", steps[0]["if"])
        self.assertEqual(steps[1]["with"]["persist-credentials"], False)
        self.assertEqual(steps[2]["run"], "node .github/oidc-handoff.cjs")
        self.assertNotIn("env", diagnostic)
        self.assertNotIn("environment", diagnostic)

if __name__ == "__main__":
    unittest.main()
