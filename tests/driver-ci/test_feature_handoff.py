import hashlib
import importlib.util
import itertools
import json
import os
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("handoff", ROOT / "scripts/feature-handoff.py")
handoff = importlib.util.module_from_spec(spec)
spec.loader.exec_module(handoff)

TARGET = {
    "architecture": "x86_64",
    "kernel": "7.3.8-300.fc45.x86_64",
    "kernel_devel_sha256": "a" * 64,
    "manifest": "sha256:" + "b" * 64,
    "version": "45.20261210.2",
}
PAYLOADS = {
    "inventory.json": b"{}",
    "luminusos-snapd.raw": b"fixture",
    "snappy.pp.bz2": b"policy",
}
PREFIX = "private-envelopes/v1/1474434141/77/3"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def recipe(directory, target, work):
    payload = work / "payload"
    payload.mkdir()
    for name, data in PAYLOADS.items():
        (payload / name).write_bytes(data)
    return payload


class FeatureHandoffTests(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = self.temp / "feature-handoff"
        self.env = {
            "GITHUB_REPOSITORY": "luminusOS/system-extensions",
            "GITHUB_REPOSITORY_ID": "1474434141",
            "GITHUB_WORKFLOW_REF": "luminusOS/system-extensions/.github/workflows/feature-handoff.yml@refs/heads/main",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_SHA": "e" * 40,
            "GITHUB_WORKFLOW_SHA": "e" * 40,
            "GITHUB_RUN_ID": "77",
            "GITHUB_RUN_ATTEMPT": "3",
            "GITHUB_OUTPUT": str(self.temp / "outputs"),
            "RUNNER_TEMP": str(self.temp),
            "RUNNER_ENVIRONMENT": "github-hosted",
            "FEATURE_ID": "snapd",
            "TARGET_JSON": handoff.canonical(TARGET).decode(),
            "DRY_RUN": "false",
            "FEATURE_RELAY_URL": "https://relay.example.test",
            "FEATURE_RELAY_AUDIENCE": "test",
            "BUNDLE": str(self.temp / "bundle"),
        }
        Path(self.env["BUNDLE"]).write_bytes(b'{"synthetic":true}')
        self.real_recipe = handoff.run_recipe
        self.run_recipe = self.enterContext(patch.object(handoff, "run_recipe", side_effect=recipe))
        self.tokens = self.enterContext(patch.object(handoff.relay, "GithubTokenProvider"))
        self.tokens.return_value.side_effect = (f"test-{i}" for i in itertools.count())

    def prepare(self):
        handoff.build(self.root, self.env)
        output = Path(self.env["GITHUB_OUTPUT"]).read_text()
        raw = (self.root / "declaration.json").read_bytes()
        self.assertEqual(output, f"digest=sha256:{digest(raw)}\n")
        self.env["DECLARATION_DIGEST"] = output.strip().split("=", 1)[1]
        self.tokens.assert_not_called()
        return json.loads(raw)

    def test_only_the_attested_declaration_bundle_and_candidate_go_to_the_relay(self):
        statement = self.prepare()
        self.assertRegex(statement["nonce"], r"^[0-9a-f]{64}$")
        self.assertEqual(statement["feature"], "snapd")
        self.assertEqual(statement["target"], TARGET)
        self.assertEqual(
            statement["producer"],
            {
                "repository": "luminusOS/system-extensions",
                "commit": "e" * 40,
                "run_id": 77,
                "attempt": 3,
                "workflow": ".github/workflows/feature-handoff.yml",
            },
        )
        archive = (self.root / "candidate.tar").read_bytes()
        self.assertEqual(statement["archive"], {"size": len(archive), "sha256": digest(archive)})
        with tarfile.open(self.root / "candidate.tar") as candidate:
            self.assertEqual(candidate.getnames(), ["candidate.json", *PAYLOADS])
            manifest = json.load(candidate.extractfile("candidate.json"))
            self.assertEqual(manifest["schema"], 2)
            self.assertEqual(manifest["feature_id"], "snapd")
            self.assertEqual(manifest["producer"], statement["producer"])
            self.assertEqual(manifest["target"], TARGET)
            for name, data in PAYLOADS.items():
                self.assertEqual(candidate.extractfile(name).read(), data)
                self.assertEqual(
                    manifest["files"][name], {"sha256": digest(data), "size": len(data)}
                )

        def receive(origin, method, route, headers, body, statuses):
            self.assertEqual((method, route), ("PUT", "/v1/candidates"))
            self.assertEqual(body, (self.root / "envelope.tar").read_bytes())
            return {
                "archive_key": PREFIX + "/candidate.tar",
                "receipt_key": PREFIX + "/receipt.json",
                "archive_size": len(body),
                "archive_sha256": digest(body),
            }

        with patch.object(handoff.relay, "request", side_effect=receive) as send:
            handoff.upload(self.root, self.env)
            send.assert_called_once()
        with tarfile.open(self.root / "envelope.tar") as envelope:
            self.assertEqual(
                envelope.getnames(), ["declaration.json", "bundle.json", "candidate.tar"]
            )
            self.assertEqual(envelope.extractfile("candidate.tar").read(), archive)
            self.assertEqual(json.load(envelope.extractfile("declaration.json")), statement)
            self.assertEqual(
                envelope.extractfile("bundle.json").read(), Path(self.env["BUNDLE"]).read_bytes()
            )
            for member in envelope:
                self.assertEqual(
                    (member.mode, member.mtime, member.uid, member.gid), (0o600, 0, 0, 0)
                )
        with patch.dict(os.environ, self.env), patch.object(sys, "argv", ["handoff", "cleanup"]):
            saved = os.umask(0o077)
            try:
                handoff.main()
                handoff.main()
            finally:
                os.umask(saved)
        self.assertFalse(self.root.exists())

    def test_invalid_dispatches_do_not_start_the_builder(self):
        for field, value in (
            ("GITHUB_REPOSITORY_ID", "123"),
            ("GITHUB_REPOSITORY", "other/system-extensions"),
            ("GITHUB_EVENT_NAME", "push"),
            ("GITHUB_REF", "refs/heads/other"),
            ("GITHUB_WORKFLOW_REF", self.env["GITHUB_WORKFLOW_REF"].replace("feature", "other")),
            ("GITHUB_WORKFLOW_SHA", "0" * 40),
            ("GITHUB_RUN_ID", "077"),
            ("GITHUB_RUN_ATTEMPT", str(2**63)),
            ("RUNNER_ENVIRONMENT", "self-hosted"),
            ("FEATURE_ID", "../snapd"),
            ("FEATURE_ID", "nvidia-driver"),
            ("TARGET_JSON", json.dumps(TARGET)),
            ("TARGET_JSON", '{"kernel":"x",' + self.env["TARGET_JSON"][1:]),
            ("TARGET_JSON", handoff.canonical(TARGET | {"architecture": "aarch64"}).decode()),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                handoff.build(self.root, self.env | {field: value})
        self.run_recipe.assert_not_called()
        self.assertFalse(self.root.exists())

    def test_dry_run_or_changed_binding_cannot_send(self):
        self.prepare()
        for field, value in (
            ("DRY_RUN", "true"),
            ("DRY_RUN", ""),
            ("DECLARATION_DIGEST", "sha256:" + "0" * 64),
            ("GITHUB_RUN_ATTEMPT", "4"),
            ("GITHUB_RUN_ID", "78"),
            ("TARGET_JSON", handoff.canonical(TARGET | {"kernel": "other.x86_64"}).decode()),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                handoff.upload(self.root, self.env | {field: value})
        (self.root / "candidate.tar").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            handoff.upload(self.root, self.env)
        self.tokens.assert_not_called()

    def test_relay_must_confirm_both_keys_for_this_run_and_attempt(self):
        self.prepare()

        def reply(origin, method, route, headers, body, statuses):
            return {
                "archive_key": PREFIX + "/candidate.tar",
                "receipt_key": "private-envelopes/v1/1474434141/77/2/receipt.json",
                "archive_size": len(body),
                "archive_sha256": digest(body),
            }

        with (
            patch.object(handoff.relay, "request", side_effect=reply),
            self.assertRaises(handoff.relay.UploadError),
        ):
            handoff.upload(self.root, self.env)
        self.assertFalse(
            handoff.relay.valid_keys(PREFIX + "/candidate.tar", PREFIX + "/receipt.json")
        )

    def test_unexpected_recipe_outputs_are_refused(self):
        def extra(directory, target, work):
            payload = recipe(directory, target, work)
            (payload / "log").write_bytes(b"private")
            return payload

        self.run_recipe.side_effect = extra
        with self.assertRaises(ValueError):
            handoff.build(self.root, self.env)
        self.assertFalse((self.root / "candidate.tar").exists())

    def test_container_must_be_gone_before_reading_outputs(self):
        with (
            patch.object(os, "getuid", return_value=1000),
            patch.object(os, "getgid", return_value=1000),
            patch.object(handoff, "docker") as docker,
        ):
            docker.side_effect = [None, "1" * 64, None, "0", "1" * 64, "1" * 64, None]
            with self.assertRaisesRegex(ValueError, "still present"):
                self.real_recipe(handoff.RECIPES["snapd"], TARGET, self.temp)
        args = docker.call_args_list[1].args
        for option in (
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pull=never",
            "1000:1000",
        ):
            self.assertIn(option, args)
        self.assertEqual(args.count("--volume"), 1)
        self.assertEqual(json.loads(args[-1]), TARGET)
        self.assertNotIn("--env", args)
        self.assertEqual(docker.call_args_list[-1].args[:2], ("image", "rm"))
