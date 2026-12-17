import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import measure
import producer

KEY = Path("/usr/share/pki/rpm-gpg/RPM-GPG-KEY-fedora-45-primary")
INPUTS = Path("/inputs")
POLICY = Path("/recipe/snappy.pp.bz2")
RPMS = {
    "snap-confine-2.77.1-0.fc45.x86_64.rpm": "38f76cc199bc99808be959086d2fd90b6feefb0e8a33a78b679b11fe6912a6d3",
    "snapd-2.77.1-0.fc45.x86_64.rpm": "df49e9d73f2cd36274298855dcdd1cec08a1704ff98d3a931ad1f33ac693f19c",
    "snapd-selinux-2.77.1-0.fc45.noarch.rpm": "ab4e9fa22dbb72f73fcd8afd683518924ae908f8019307b4eb85fb5365fa8c73",
}


def prepare():
    pins = {INPUTS / name: digest for name, digest in RPMS.items()}
    pins[KEY] = "846912c73a910dab32da8ef0c0d68cb89d11ff514f598d2d1dd96d04d58b2425"
    for path, digest in pins.items():
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"unexpected input digest for {path.name}")
    (policy_rpm,) = (INPUTS / name for name in RPMS if name.startswith("snapd-selinux-"))
    producer.export_policy(producer.Services(), key_path=KEY, rpm_path=policy_rpm, output=POLICY)
    POLICY.chmod(0o444)


class OfflinePolicy(measure.SystemBackend):
    def __init__(self):
        super().__init__()
        (self.policy,) = Path("/etc/selinux/targeted/policy").glob("policy.[0-9]*")

    def is_valid(self, context):
        # Check the compiled Fedora policy without consulting the runner's kernel.
        measure.validate_selinux_context(context)
        with tempfile.NamedTemporaryFile() as spec:
            spec.write(f"{spec.name} {context}\n".encode("ascii"))
            spec.flush()
            result = subprocess.run(
                ["setfiles", "-n", "-c", self.policy, spec.name, spec.name],
                timeout=30,
                check=False,
            )
            return result.returncode == 0


def build(target, work):
    if target["architecture"] != "x86_64":
        raise ValueError("expected an x86_64 target")
    version = target["version"]
    if not re.fullmatch(r"45\.(?:[0-9]{8}\.[0-9]+|[0-9a-f]{12})", version):
        raise ValueError("expected a Fedora 45 Workstation version")
    release = work / "os-release"
    release.write_text(f"ID=fedora\nVERSION_ID=45\nSYSEXT_LEVEL={version}\n")
    services = producer.Services(os_release=release)
    inputs = {"key_path": KEY, "rpm_paths": [INPUTS / name for name in RPMS]}
    request = work / "request.json"
    request.write_bytes(producer.measurement_request(services, base="/", **inputs))
    labels = work / "labels.json"
    labels.write_bytes(measure.RealLab(OfflinePolicy()).measure_request(request.read_bytes()))
    contexts = producer.parse_json(labels.read_bytes())
    if (
        contexts[producer.DAEMON] != "system_u:object_r:snappy_exec_t:s0"
        or contexts[producer.CONFINE] != "system_u:object_r:snappy_confine_exec_t:s0"
    ):
        raise ValueError("unexpected snapd executable labels")
    output = Path("/output/payload")
    result = producer.build(
        services,
        **inputs,
        os_release_path=release,
        output_dir=output,
        expect_request=request,
        labels_path=labels,
    )
    if producer.policy_metadata(POLICY.read_bytes()) != result["inventory"]["policy"]:
        raise ValueError("policy differs from the one used to label the image")
    shutil.copyfile(POLICY, output / POLICY.name)


if __name__ == "__main__":
    if sys.argv[1:] == ["prepare"]:
        prepare()
    elif len(sys.argv) == 3 and sys.argv[1] == "build":
        with tempfile.TemporaryDirectory() as directory:
            build(producer.parse_json(sys.argv[2]), Path(directory))
    else:
        raise SystemExit("expected prepare or build TARGET_JSON")
