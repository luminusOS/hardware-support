# Synthetic sandbox proof

The separate `decoder-probe` PR job recreates the NVIDIA toolchain recipe
with the same sandbox options. It is not a replay of a historical image.
If `zstd` is unavailable on `PATH`, the probe tries to execute an inert
binary copied into `${TMPDIR:-/tmp}`. If access is denied, it compares the
same image with `zstd` explicitly installed before the container starts.
The comparison uses no NVIDIA inputs and does not change recipe verification.
Its result cannot establish the cause of an earlier extraction failure.

On pull requests to canonical `main`, `sandbox-proof` runs on the hosted
Ubuntu 24.04 x86-64 runner. It pulls the Fedora 45 amd64 manifest pinned in
`verify_sandbox.py` from `registry.fedoraproject.org` before container
creation. Container creation does not pull. The two bind mounts contain only
disposable synthetic data.
The fixture checks its nonroot identity, zero capabilities, no-new-privileges,
read-only root and input mounts, writable output mount, loopback-only
networking, and absence of the fake OIDC and runner-command variables.
The host checks the exact bind mounts and network mode.

After successful exit, the host requires removal of the exact container ID
and confirms it is absent from the runtime's container list. Only then does
it verify the host canaries and read the fixed `result.txt` as a bounded,
single-link regular file. The uploader is an in-memory mock. The unit tests
check that teardown uncertainty, FIFOs, symlinks, hard links and oversized
results produce no calls.

Replay the collector tests and check the shell fixture:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests/driver-ci -v
bash -n tests/driver-ci/sandbox_fixture.sh
```

If the Fedora 45 image ID in `CACHED_IMAGE` is already available to rootless
Podman, run an offline smoke test without pulling:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tests/driver-ci/verify_sandbox.py --cached-podman
```

The smoke test uses the same fixture, collector, and core container settings,
but a different Fedora 45 image build and Podman rather than hosted Docker.
The Podman path keeps the caller's UID/GID mapping, relabels the two temporary
mounts for SELinux and disables Podman's implicit writable tmpfs mounts.
The default Docker mode requires the exact hosted image to be present
already; `--pull-hosted` explicitly permits pulling the pinned manifest.

These checks exercise the declared runtime configuration and fixture
behavior on a specific run. Local success does not establish hosted parity.
The proof does not exercise host credential access, escapes, real driver
builds, a real uploader, or production workload isolation.
