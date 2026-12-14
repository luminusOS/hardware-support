import subprocess
import tempfile
from pathlib import Path

CURRENT = "luminusOS/system-extensions"
GUARD = (
    "github.repository != 'luminusOS/system-extensions' || github.repository_id != '1474434141' || "
    "github.ref != 'refs/heads/main' || "
    "github.event_name != 'workflow_dispatch'"
)
CHECKOUT = {
    "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
    "with": {"persist-credentials": False},
}
CONTEXT = {"name": "Enforce trusted context", "if": GUARD, "run": "exit 1"}
NO_OIDC = {
    "ACTIONS_ID_TOKEN_REQUEST_URL": "",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "",
    "PYTHONDONTWRITEBYTECODE": "1",
}
HANDOFF = [
    CONTEXT,
    CHECKOUT,
    {
        "name": "Download and verify inputs",
        "env": {
            "TARGET_JSON": "${{ inputs.target_json }}",
            "KERNEL_DEVEL_URL": "${{ inputs.kernel_devel_url }}",
            "NOTICE_PINS_JSON": "${{ inputs.notice_pins_json }}",
            **NO_OIDC,
        },
        "run": "python3 extensions/nvidia-open/bin/hosted-handoff-run.py prepare",
    },
    {
        "name": "Build offline",
        "env": NO_OIDC,
        "run": "python3 extensions/nvidia-open/bin/hosted-handoff-run.py build",
    },
    {
        "name": "Publish public metadata",
        "id": "publish",
        "env": {"DRY_RUN": "${{ inputs.dry_run }}", "PYTHONDONTWRITEBYTECODE": "1"},
        "run": "python3 extensions/nvidia-open/bin/hosted-handoff-run.py publish",
    },
    {
        "name": "Remove private scratch",
        "if": "always()",
        "env": NO_OIDC,
        "run": "python3 extensions/nvidia-open/bin/hosted-handoff-run.py cleanup",
    },
]
DIAGNOSTIC = [
    CONTEXT,
    CHECKOUT,
    {"name": "Verify signed OIDC identity", "run": "node .github/oidc-handoff.cjs"},
]


def validate(workflow):
    if (
        set(workflow) != {"name", True, "permissions", "jobs"}
        or workflow["permissions"] != {}
    ):
        raise ValueError("unexpected workflow configuration")
    if set(workflow["jobs"]) != {"handoff", "oidc-diagnostic"}:
        raise ValueError("unexpected jobs")
    for name, expected_if, expected_steps in (
        ("handoff", "${{ !inputs.oidc_diagnostic }}", HANDOFF),
        ("oidc-diagnostic", "${{ inputs.oidc_diagnostic }}", DIAGNOSTIC),
    ):
        job = workflow["jobs"][name]
        if (
            set(job)
            - {"if", "runs-on", "timeout-minutes", "permissions", "outputs", "steps"}
            or job.get("if") != expected_if
            or job.get("runs-on") != "ubuntu-24.04"
            or job.get("steps") != expected_steps
        ):
            raise ValueError("unexpected job or step")


def replay(workflow, diagnostic, context, fail_command=None):
    validate(workflow)
    repo = context.get("repository", CURRENT)
    reject = (
        repo != CURRENT
        or context.get("repository_id", "1474434141") != "1474434141"
        or context.get("ref", "refs/heads/main") != "refs/heads/main"
        or context.get("event", "workflow_dispatch") != "workflow_dispatch"
    )
    steps = DIAGNOSTIC if diagnostic else HANDOFF
    actions = []
    failed = False
    with tempfile.TemporaryDirectory(prefix="handoff-replay-") as temp:
        root = Path(temp)
        for command in ("node", "python3"):
            stub = root / command
            stub.write_text(
                "#!/bin/sh\n[ ! -e /etc/passwd ] && [ ! -e /proc/net ] || exit 3\n"
                'printf "%s\\n" "$0 $*" >> /work/effects\n'
                'if [ "$*" = "$FAIL_COMMAND" ]; then exit 1; fi\n'
            )
            stub.chmod(0o755)

        def execute(command):
            return subprocess.run(
                [
                    "/usr/bin/bwrap",
                    "--unshare-all",
                    "--die-with-parent",
                    "--new-session",
                    "--clearenv",
                    "--ro-bind",
                    "/usr/lib",
                    "/usr/lib",
                    "--ro-bind",
                    "/usr/lib64",
                    "/usr/lib64",
                    "--symlink",
                    "usr/lib",
                    "/lib",
                    "--symlink",
                    "usr/lib64",
                    "/lib64",
                    "--dir",
                    "/bin",
                    "--ro-bind",
                    "/usr/bin/bash",
                    "/bin/bash",
                    "--symlink",
                    "bash",
                    "/bin/sh",
                    "--bind",
                    temp,
                    "/work",
                    "--chdir",
                    "/work",
                    "--setenv",
                    "PATH",
                    "/work",
                    "--setenv",
                    "FAIL_COMMAND",
                    fail_command or "",
                    "/bin/bash",
                    "-eu",
                    "-c",
                    command,
                ],
                capture_output=True,
                check=False,
            ).returncode

        for step in steps:
            if step is CONTEXT:
                if reject:
                    failed = execute(step["run"]) != 0
                continue
            if failed and step.get("if") != "always()":
                continue
            if "uses" in step:
                actions.append(step["uses"])
            elif execute(step["run"]) != 0:
                failed = True
        effects = root / "effects"
        calls = effects.read_text().splitlines() if effects.exists() else []
    return {"failed": failed, "actions": actions, "calls": calls}
