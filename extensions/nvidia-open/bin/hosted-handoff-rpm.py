"""Fedora 45 RPM signature verification in an isolated RPM database."""

import re
import subprocess
import tempfile
from pathlib import Path

FEDORA_45_FINGERPRINT = "4F50A6114CD5C6976A7F1179655A4B02F577861E"
FEDORA_45_KEY = "/usr/share/pki/rpm-gpg/RPM-GPG-KEY-fedora-45-primary"
HEADER_OK = re.compile(
    r"Header (?:(?:OpenPGP (?:V[46] )?)|(?:V[46] ))"
    r"(?P<algorithm>RSA/SHA(?:256|384|512)) [Ss]ignature, "
    r"(?:key ID (?P<keyid>[0-9a-fA-F]{8}|[0-9a-fA-F]{16})|"
    r"key fingerprint: (?P<fingerprint>[0-9a-fA-F]{40})): OK"
)
ALGORITHM = re.compile(r"(RSA/SHA(?:256|384|512)), ")
DIGEST_OK = re.compile(r"(?:(?P<area>Header|Payload) (?P<algorithm>SHA(?:1|256|384|512))|MD5) digest: OK")


class RpmCommandError(ValueError):
    def __init__(self, rc):
        self.rc = rc
        super().__init__("RPM verification command failed")


def parse_verification(output, package):
    lines = output.splitlines()
    if not lines or lines[0] != f"{package}:":
        raise ValueError("invalid RPM verification header")
    signatures = []
    digests = set()
    for raw in lines[1:]:
        line = raw.strip()
        if not line:
            continue
        signature = HEADER_OK.fullmatch(line)
        digest = DIGEST_OK.fullmatch(line)
        if signature:
            keyid = signature.group("keyid")
            fingerprint_value = signature.group("fingerprint")
            if ((keyid and keyid.upper() not in (FEDORA_45_FINGERPRINT[-8:], FEDORA_45_FINGERPRINT[-16:]))
                    or (fingerprint_value and fingerprint_value.upper() != FEDORA_45_FINGERPRINT)):
                raise ValueError("unexpected RPM signing key")
            signatures.append(signature.group("algorithm"))
        elif digest:
            if digest.group("algorithm") in ("SHA256", "SHA384", "SHA512"):
                digests.add(digest.group("area"))
        else:
            raise ValueError("unexpected RPM verification output")
    if not signatures or not {"Header", "Payload"} <= digests or len(set(signatures)) != 1:
        raise ValueError("missing RPM signature or strong digest")
    return signatures[0]


def run(args, root):
    env = {"PATH": "/usr/bin:/bin", "HOME": str(root), "LC_ALL": "C"}
    try:
        result = subprocess.run(args, env=env, capture_output=True, check=True, timeout=120)
        return result.stdout.decode("utf-8", "strict")
    except subprocess.CalledProcessError as error:
        raise RpmCommandError(error.returncode) from None
    except (subprocess.SubprocessError, OSError, UnicodeError) as error:
        raise ValueError("RPM verification command failed") from error


def fingerprint(key, root):
    home = root / "gpg"
    home.mkdir(mode=0o700)
    output = run(["gpg", "--no-options", "--homedir", str(home), "--batch",
                  "--with-colons", "--import-options", "show-only", "--import", str(key)], root)
    primaries = []
    pending = False
    for line in output.splitlines():
        fields = line.split(":")
        if fields[0] in ("sec", "ssb"):
            raise ValueError("secret key material is not allowed")
        if fields[0] == "pub":
            if pending:
                raise ValueError("missing primary fingerprint")
            pending = True
        elif fields[0] == "sub" and pending:
            raise ValueError("missing primary fingerprint")
        elif fields[0] == "fpr" and pending:
            if len(fields) <= 9 or re.fullmatch(r"[0-9A-F]{40}|[0-9A-F]{64}", fields[9]) is None:
                raise ValueError("invalid primary fingerprint")
            primaries.append(fields[9])
            pending = False
    if pending or len(primaries) != 1:
        raise ValueError("expected one primary key")
    return primaries[0]


def verify(package, key=FEDORA_45_KEY):
    with tempfile.TemporaryDirectory(prefix="rpm-verify-") as tmp:
        root = Path(tmp)
        if fingerprint(key, root) != FEDORA_45_FINGERPRINT:
            raise ValueError("Fedora key fingerprint mismatch")
        db = root / "rpmdb"
        db.mkdir(mode=0o700)
        command = ["rpm", "--noplugins", "--define", "_keyring rpmdb", "--dbpath", str(db)]
        run([*command, "--import", str(key)], root)
        output = run([*command, "--define", "_pkgverify_level all", "-Kv", str(package)], root)
        algorithm = parse_verification(output, package)
        tags = run([*command, "-qp", "--qf",
                    ("%{RSAHEADER:pgpsig}\\n%{DSAHEADER:pgpsig}\\n"
                     "%{SIGPGP:pgpsig}\\n%{SIGGPG:pgpsig}\\n"), str(package)], root).splitlines()
        if len(tags) != 4 or tags[0] == "(none)":
            raise ValueError("missing RPM header signature")
        present = [ALGORITHM.match(tag) for tag in tags if tag != "(none)"]
        if any(value is None for value in present) or present[0].group(1) != algorithm:
            raise ValueError("invalid RPM signature tags")
