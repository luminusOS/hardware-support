import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


class DecoderProbeWorkflowTests(unittest.TestCase):
    def test_probe_is_an_inert_read_only_pull_request_job(self):
        workflow = yaml.load(
            (ROOT / ".github/workflows/synthetic-driver-ci.yml").read_text(),
            Loader=yaml.BaseLoader,
        )
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertEqual(workflow["on"]["pull_request"], {"branches": ["main"]})
        self.assertEqual(
            workflow["jobs"]["decoder-probe"],
            {
                "if": "github.repository_id == '1474434141' && github.event_name == 'pull_request'",
                "runs-on": "ubuntu-24.04",
                "timeout-minutes": "15",
                "steps": [
                    {
                        "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                        "with": {"persist-credentials": "false"},
                    },
                    {"run": "bash tests/driver-ci/verify-decoder.sh"},
                ],
            },
        )

    def test_recreated_image_and_sandbox_options_match_recipe(self):
        recipe = (ROOT / "extensions/nvidia-open/bin/ci-verify-recipes.sh").read_text()
        probe = (ROOT / "tests/driver-ci/verify-decoder.sh").read_text()
        for option in (
            "--platform linux/amd64", "--network none", "--log-driver none",
            "--cap-drop ALL", "--security-opt no-new-privileges", "--read-only",
            "--tmpfs /tmp:rw,nosuid,nodev,mode=1777", "--env HOME=/tmp",
            '--user "$(id -u):$(id -g)"',
        ):
            self.assertIn(option, recipe)
            self.assertIn(option, probe)
        stock_dockerfile = re.search(r"<<'DOCKERFILE'\n(.*?)\nDOCKERFILE", recipe, re.DOTALL)[1]
        self.assertIn(f"\n{stock_dockerfile}\nDOCKERFILE\n", probe)
        self.assertIn("--pull never", probe)
        self.assertNotIn("ci-fetch.py", probe)
