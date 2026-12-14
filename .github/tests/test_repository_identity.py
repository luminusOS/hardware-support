import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class RepositoryIdentityTests(unittest.TestCase):
    def test_identity_checks_run_in_unguarded_source_checks(self):
        workflow = (ROOT / ".github/workflows/synthetic-driver-ci.yml").read_text()
        source = workflow.split("  source-checks:\n", 1)[1].split(
            "\n  sandbox-proof:", 1
        )[0]
        self.assertNotRegex(source, r"(?m)^    if:")
        self.assertIn(
            "python3 -m unittest discover -s .github/tests -p test_repository_identity.py",
            source,
        )

    def test_handoff_requires_future_name_and_immutable_id(self):
        workflow = (ROOT / ".github/workflows/nvidia-open-handoff.yml").read_text()
        self.assert_handoff_guard(workflow)

    def assert_handoff_guard(self, workflow):
        top_lines = re.findall(r"(?m)^[^ \t#\n].*$", workflow)
        top_keys = []
        for line in top_lines:
            match = re.match(r"([A-Za-z_][A-Za-z0-9_-]*):", line)
            self.assertIsNotNone(match)
            top_keys.append(match.group(1))
        self.assertEqual(len(top_keys), len(set(top_keys)))
        job_headers = list(re.finditer(r"(?m)^jobs[ \t]*:.*$", workflow))
        self.assertEqual(len(job_headers), 1)
        self.assertEqual(job_headers[0].group(), "jobs:")
        jobs_section = re.split(
            r"(?m)^[^ \t#\n]", workflow[job_headers[0].end() + 1 :], maxsplit=1
        )[0]
        jobs = re.split(r"(?m)^  (?=[^ \t#\n])", jobs_section)
        for job in jobs[1:]:
            self.assertRegex(job, r"\A[A-Za-z_][A-Za-z0-9_-]*:\n")
        handoffs = [job for job in jobs if job.startswith("handoff:\n")]
        self.assertEqual(len(handoffs), 1)
        properties = re.findall(r"(?m)^    ([^ \t#\n].*)$", handoffs[0])
        property_keys = []
        for line in properties:
            match = re.match(r"([A-Za-z_][A-Za-z0-9_-]*):", line)
            self.assertIsNotNone(match)
            property_keys.append(match.group(1))
        self.assertEqual(len(property_keys), len(set(property_keys)))
        steps_headers = list(re.finditer(r"(?m)^    steps[ \t]*:.*$", handoffs[0]))
        self.assertEqual(len(steps_headers), 1)
        self.assertEqual(steps_headers[0].group(), "    steps:")
        prefix = (
            workflow[: job_headers[0].end()] + handoffs[0][: steps_headers[0].end()]
        )
        self.assertNotRegex(prefix, r"[|>\t]")
        steps_section = re.split(
            r"(?m)^    (?=[^ \t#\n])",
            handoffs[0][steps_headers[0].end() + 1 :],
            maxsplit=1,
        )[0]
        blocks = re.split(r"(?m)^      - ", steps_section)
        guards = [
            block
            for block in blocks[1:]
            if block.startswith("name: Enforce trusted context\n")
        ]
        self.assertEqual(len(guards), 1)
        guard = guards[0].splitlines()
        self.assertEqual(
            guard,
            [
                "name: Enforce trusted context",
                (
                    "        if: github.repository != 'luminusOS/system-extensions' || "
                    "github.repository_id != '1474434141' || "
                    "github.ref != 'refs/heads/main' || "
                    "github.event_name != 'workflow_dispatch'"
                ),
                "        run: exit 1",
            ],
        )

    def test_handoff_guard_cannot_be_faked_by_other_job_or_comment(self):
        workflow = (ROOT / ".github/workflows/nvidia-open-handoff.yml").read_text()
        normal, diagnostic = workflow.split("\n  oidc-diagnostic:", 1)
        header = "      - name: Enforce trusted context\n"
        condition = next(
            line for line in normal.splitlines() if "github.repository !=" in line
        )
        step = header + condition + "\n        run: exit 1\n"
        self.assertEqual(normal.count(step), 1)
        moved = (
            normal.replace(step, "", 1)
            + "\n  intermediate:\n    steps:\n"
            + step
            + "      - name: Next\n        run: true\n"
            + "\n  renamed-diagnostic:"
            + diagnostic.replace(
                "name: Enforce trusted context", "name: Diagnostic guard"
            )
        )
        commented = (
            normal.replace(
                header,
                "      - name: Other\n#      - name: Enforce trusted context\n",
                1,
            )
            + "\n  oidc-diagnostic:"
            + diagnostic
        )
        scalar = (
            normal.replace(
                "    steps:\n" + step,
                "    name: |\n#    steps:\n" + step + "    steps: # actual\n"
                "      - name: Harmless\n        run: true\n",
                1,
            )
            + "\n  oidc-diagnostic:"
            + diagnostic
        )
        for label, candidate in (
            ("other job", moved),
            ("comment", commented),
            ("scalar", scalar),
        ):
            with self.subTest(label=label), self.assertRaises(AssertionError):
                self.assert_handoff_guard(candidate)

    def test_synthetic_ci_requires_future_name_and_immutable_id(self):
        workflow = (ROOT / ".github/workflows/synthetic-driver-ci.yml").read_text()
        self.assertIn(
            "github.repository == 'luminusOS/system-extensions' && "
            "github.repository_id == '1474434141'",
            workflow,
        )

    def test_diagnostic_executes_future_identity_checks_without_publication(self):
        workflow = (
            ROOT / ".github/workflows/issue225-synthetic-attestation.yml"
        ).read_text()
        repo = "luminusOS/system-extensions"
        self.assertIn(
            f"github.repository == '{repo}' && github.repository_id == '1474434141'",
            workflow,
        )
        self.assertIn(f"--repo {repo}", workflow)
        self.assertIn(
            f"--signer-workflow {repo}/.github/workflows/issue225-synthetic-attestation.yml",
            workflow,
        )
        self.assertIn("push-to-registry: false", workflow)
        self.assertIn("create-storage-record: false", workflow)
        script = textwrap.dedent(
            workflow.split("python3 -c '\n", 1)[1].split("\n          '", 1)[0]
        )
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "issue225-synthetic"
            root.mkdir()
            declaration = b'{"synthetic":true}'
            (root / "declaration.json").write_bytes(declaration)
            cert = {
                "issuer": "https://token.actions.githubusercontent.com",
                "sourceRepositoryIdentifier": "1474434141",
                "runInvocationURI": f"https://github.com/{repo}/actions/runs/77/attempts/3",
                "buildSignerURI": f"https://github.com/{repo}/.github/workflows/issue225-synthetic-attestation.yml@refs/heads/main",
            }
            statement = {
                "_type": "https://in-toto.io/Statement/v1",
                "predicateType": "https://slsa.dev/provenance/v1",
                "subject": [
                    {
                        "name": "declaration.json",
                        "digest": {"sha256": hashlib.sha256(declaration).hexdigest()},
                    }
                ],
            }
            env = os.environ | {
                "RUNNER_TEMP": temp,
                "GITHUB_RUN_ID": "77",
                "GITHUB_RUN_ATTEMPT": "3",
            }
            for field, bad in (
                (None, None),
                ("sourceRepositoryIdentifier", "1474434142"),
                (
                    "runInvocationURI",
                    cert["runInvocationURI"].replace(
                        repo, "luminusOS/hardware-support"
                    ),
                ),
                (
                    "buildSignerURI",
                    cert["buildSignerURI"].replace(repo, "luminusOS/hardware-support"),
                ),
            ):
                candidate = cert | ({field: bad} if field else {})
                (root / "verification.json").write_text(
                    json.dumps(
                        [
                            {
                                "verificationResult": {
                                    "signature": {"certificate": candidate},
                                    "statement": statement,
                                }
                            }
                        ]
                    )
                )
                result = subprocess.run(
                    [sys.executable, "-c", script],
                    env=env,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode == 0, field is None, result.stderr)


if __name__ == "__main__":
    unittest.main()
