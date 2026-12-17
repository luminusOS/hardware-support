"""Check image references, not OCI signature authenticity.

The verify_sandbox.py proof checks sandbox isolation and teardown.
"""

import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
IMAGE = (
    "registry.fedoraproject.org/fedora@sha256:"
    "9a25fbd290b867469a9da1ba235b81a41fdde57e007532efb25c34ccde0442ed"
)
IMAGE_FILES = (
    "extensions/snapd/Containerfile",
    "extensions/nvidia-open/bin/ci-verify-recipes.sh",
    "extensions/nvidia-open/bin/hosted-handoff-run.py",
    "tests/driver-ci/nvidia-prerequisites.sh",
    "tests/driver-ci/verify-decoder.sh",
    "tests/driver-ci/verify_sandbox.py",
)


def operational_sources(root: Path = ROOT):
    suffixes = {".py", ".sh", ".yml", ".yaml", ".js", ".mjs", ".cjs", ".json"}
    sources = {}
    for path in root.rglob("*"):
        relative = path.relative_to(root)
        if (
            not path.is_file()
            or any(part in {".git", "docs", "__pycache__"} for part in relative.parts)
            or "tests" in relative.parts
            and relative.parts[:2] != ("tests", "driver-ci")
            or path.name.startswith("test_")
            or path.suffix not in suffixes
            and path.name not in {"Justfile", "Dockerfile", "Containerfile"}
            and not path.name.startswith(("Dockerfile.", "Containerfile."))
        ):
            continue
        sources[str(relative)] = path.read_text()
    return sources


def validate_registry_policy(sources):
    image_pattern = re.compile(
        r"(?<![\w./-])(?:(?:[a-z0-9._-]+(?::[0-9]+)?/)+fedora"
        r"(?:[@:][a-zA-Z0-9._:/@+-]+)?"
        r"|fedora(?::[a-zA-Z0-9_][a-zA-Z0-9_.-]*|@sha256:[a-zA-Z0-9]+))"
        r"(?=$|[^a-zA-Z0-9._/-])",
        re.IGNORECASE,
    )
    unqualified = re.compile(
        r"^[ \t]*FROM[ \t]+(?:--\S+[ \t]+)*fedora(?=[:@\s]|$)",
        re.IGNORECASE | re.MULTILINE,
    )
    pinned = re.compile(r"registry\.fedoraproject\.org/fedora@sha256:([0-9a-f]{64})")
    digests = set()
    references = set()
    for path, source in sources.items():
        normalized = re.sub(r'"\s*\n\s*"', "", source)
        assert "quay.io" not in normalized.lower(), f"{path}: forbidden registry"
        assert not unqualified.search(normalized), f"{path}: unqualified Fedora image"
        for match in image_pattern.finditer(normalized):
            image = match.group()
            valid = pinned.fullmatch(image)
            assert valid, f"{path}: invalid Fedora image {image}"
            references.add(path)
            digests.add(valid.group(1))
    assert set(IMAGE_FILES) <= references, "missing expected Fedora image reference"
    assert len(digests) == 1, "Fedora image digests differ"


class RegistryPolicyTests(unittest.TestCase):
    def test_repository_operational_sources_obey_policy(self):
        validate_registry_policy(operational_sources())

    def test_rejects_registry_and_digest_mutations(self):
        original = {path: f'IMAGE="{IMAGE}"' for path in IMAGE_FILES}
        validate_registry_policy(original)
        mutations = {
            "quay": IMAGE.replace("registry.fedoraproject.org", "quay.io"),
            "drift": IMAGE[:-1] + ("0" if IMAGE[-1] != "0" else "1"),
            "tag": "registry.fedoraproject.org/fedora:latest",
            "short_digest": IMAGE[:-1],
            "long_digest": IMAGE + "0",
            "upper_hex": IMAGE[:-1] + "A",
            "wrong_path": IMAGE.replace("/fedora@", "/fedora/fedora@"),
            "different_registry": IMAGE.replace(
                "registry.fedoraproject.org", "docker.io"
            ),
            "unqualified": "fedora:latest",
        }
        for name, value in mutations.items():
            with self.subTest(mutation=name):
                sources = original | {IMAGE_FILES[0]: f"FROM {value}\n"}
                with self.assertRaises(AssertionError):
                    validate_registry_policy(sources)

    def test_rejects_missing_reference(self):
        sources = {path: f'IMAGE="{IMAGE}"' for path in IMAGE_FILES}
        sources[IMAGE_FILES[0]] = "echo no-image"
        with self.assertRaises(AssertionError):
            validate_registry_policy(sources)

    def test_rejects_quay_in_new_operational_file(self):
        sources = {path: f'IMAGE="{IMAGE}"' for path in IMAGE_FILES}
        sources["scripts/new.sh"] = "podman pull quay.io/example/image:latest"
        with self.assertRaises(AssertionError):
            validate_registry_policy(sources)

    def test_rejects_unqualified_from_with_platform(self):
        sources = {path: f'IMAGE="{IMAGE}"' for path in IMAGE_FILES}
        sources["Dockerfile"] = "FROM --platform=linux/amd64 fedora\n"
        with self.assertRaises(AssertionError):
            validate_registry_policy(sources)

    def test_accepts_benign_fedora_text(self):
        sources = {path: f'IMAGE="{IMAGE}"' for path in IMAGE_FILES}
        for text in (
            "# RPMs fetched from Fedora 45",
            "jobs:\n  fedora:",
            "printf Fedora: ok",
            "# contact fedora@example.org",
        ):
            with self.subTest(text=text):
                validate_registry_policy(sources | {"scripts/example.sh": text})

    def test_collects_named_containerfiles(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in (
                "Dockerfile",
                "Dockerfile.test",
                "Containerfile",
                "Containerfile.test",
            ):
                (root / name).write_text("FROM scratch\n")
            self.assertEqual(
                set(operational_sources(root)),
                {
                    "Dockerfile",
                    "Dockerfile.test",
                    "Containerfile",
                    "Containerfile.test",
                },
            )
