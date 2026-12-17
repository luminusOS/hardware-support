# Candidate handoff to `images`

The NVIDIA build is a producer step, not an admission or release interface.
Its checksums detect corruption; they do not authenticate the producer.

1. **Freeze the target.** `images` supplies the target image build, OCI
   platform manifest digest, architecture, kernel release and verified
   `kernel-devel` identity from the frozen candidate. A moving tag, the
   runner's active kernel, or just the NVIDIA driver version is not a target
   identity.
2. **Build and record.** `system-extensions` records the exact producer repo,
   commit, workflow/run/attempt, input pins and artifact digests. For NVIDIA,
   build unsigned open modules against the supplied kernel and keep those
   separate from the byte-pinned userspace and GA10x blobs. Include the
   matching source and original notices for the final companion.
3. **Admit privately.** `images` verifies the approved producer workflow and
   run identity from trusted provenance independent of the candidate
   metadata. It checks exact file names, sizes, hashes and target identity.
   Mismatches or missing provenance are refusals. Do not pass production
   signing or publication credentials to the build repository.
4. **Sign and assemble.** The protected release path checks module metadata,
   signs modules under separate module trust, assembles the passive
   `early.cpio.gz` and target-labelled `runtime.raw`, and binds them to the
   target in the signed manifest. The release supplies source and notices
   outside the passive archive. Only `images` can authorize publication, after
   the existing validation and manual approval gates.

The MacBook Bluetooth recipe is future work. It can use this provenance and
admission boundary without adopting the NVIDIA early-boot archive.

## Testing features

The [feature handoff](../.github/workflows/feature-handoff.yml) builds a
schema 2 candidate for one Workstation target. Start with a manual dispatch
on `main`. Choose `feature_id=snapd` and paste the exact single-line
`target.json` from the
[Workstation target run](https://github.com/luminusOS/images/blob/main/.github/workflows/nvidia-testing-target.yml)
into `target_json`. Keep the image and target run IDs and attempts for
admission. The target includes the linux/amd64 manifest digest, version,
architecture, kernel and kernel-devel SHA-256.

Leave `dry_run` enabled to exercise the recipe and candidate packer with
read-only permissions. Both jobs discard their private files after the
run. The dry run needs no relay configuration and produces no attestation.

For a private handoff, configure the repository variables
`FEATURE_RELAY_URL` and `FEATURE_RELAY_AUDIENCE` for a dedicated
[relay deployment](https://github.com/luminusOS/images/tree/main/services/hardware-relay#object-layout).
Use its HTTPS origin and matching OIDC audience. Restrict the relay to
`luminusOS/system-extensions` (ID `1474434141`), `workflow_dispatch`,
`refs/heads/main` and `.github/workflows/feature-handoff.yml`. Keep the
NVIDIA relay configuration separate. This repository needs no R2 credentials.

Dispatch again with `dry_run=false`. The workflow attests the SHA-256 of
a private declaration that binds a random nonce, the feature, producer
attempt, target, archive size and digest. Only the salted declaration
digest is submitted for attestation. The workflow verifies the bundle
before sending a USTAR envelope containing `declaration.json`,
`bundle.json` and `candidate.tar` to the relay. The private prefix is
`private-envelopes/v1/1474434141/<run_id>/<attempt>/`. The receipt commits
the outer envelope. Retain the successful run ID, attempt and commit for
[review in images](https://github.com/luminusOS/images/blob/main/docs/nvidia-testing-publication.md#preview-an-approved-admission).
Each retry needs its own attempt. A successful upload grants no release
approval.

To add a recipe, register its directory in `RECIPES` in
[`scripts/feature-handoff.py`](../scripts/feature-handoff.py). The
directory supplies `recipe.json` and a `Containerfile` built from the
repository root. Its entrypoint receives the canonical target JSON as
one argument. The offline, non-root build must write exactly the files
listed in the recipe under `/output/payload`. Register the same filenames
and workflow identity in the consumer policy before requesting admission.

## Hosted NVIDIA recipe verification

For local integration, `build-modules.sh` also accepts a frozen Workstation
target as JSON:

```sh
bash extensions/nvidia-open/bin/build-modules.sh \
  "$source_archive" "$kernel_devel_rpm" "$scratch" \
  --target-json "$workstation_target_json"
```

The trusted integrator must authenticate the frozen target's origin and verify
that its digest, kernel and RPM hash correspond to the same Workstation image.
The object uses the same `version`, `manifest`, `architecture`, `kernel`,
and `kernel_devel_sha256` fields as the candidate assembler. The version
accepts the historical numeric date format or `45.` followed by
exactly 12 lowercase hexadecimal digits. The manifest
must be a SHA-256 OCI platform digest, and the architecture and kernel
release must both identify x86_64. The RPM bytes are verified against the
supplied SHA-256 before extraction (an isolated NEVRA is never accepted), and
the kernel release selects the build tree and expected module vermagic. The
build writes a deterministic `module-receipt.json` alongside the four unsigned
modules, recording the target identity, `signer: ""` and exact module sizes
and SHA-256 digests. `module-receipt.py` always copies each module into a
private `0700`/`0600` temporary file while hashing it and runs `modinfo` on
that private copy to verify `signer == ""`, `vermagic`, and the driver
version before emitting the receipt. Pass that file to
`assemble-local-candidate.py` with `--module-receipt` and supply the same
frozen object to `--target`. Assembly compares the entire target, unsigned
`signer: ""` claim, and the sizes and hashes of the copied modules against the
receipt before producing `candidate.json`.

For the companion archive, `source-and-notices.py` builds and independently
verifies a deterministic `source-and-notices.tar.gz` (canonical USTAR with
zeroed timestamps/UIDs/GIDs inside a timestamp-free gzip stream) containing
the four required notices (`NVIDIA-LICENSE`, `NVIDIA-acknowledgements.html`,
`NVIDIA-supported-gpus-LICENSE`, `kernel-open-COPYING`),
`open-gpu-kernel-modules-620.70.06.tar.gz`, and a verifiable `SHA256SUMS`.
Both `build` and `verify` enforce the repository's known SHA-256 pins for
`NVIDIA-LICENSE` and `open-gpu-kernel-modules-620.70.06.tar.gz` by default
(fail-closed), rejecting any divergent `--pins-json` or archive even when
`SHA256SUMS` is self-consistent:

```sh
python3 extensions/nvidia-open/bin/source-and-notices.py build \
  --output "$scratch/source-and-notices.tar.gz" \
  --pins-json "$companion_pins_json" \
  --input-dir "$companion_inputs"
python3 extensions/nvidia-open/bin/source-and-notices.py verify \
  --archive "$scratch/source-and-notices.tar.gz" \
  --pins-json "$companion_pins_json"
```

The receipt and companion archive are not signed and do not establish
provenance. The integrator must protect their origin and integrity from build
through assembly; an attacker who can replace both receipt and inputs can
fabricate a match. This check does not authenticate the object, prove the RPM
belongs to the image, verify its RPM signature, or retrieve the RPM. For
Fedora inputs the integrator must independently verify the RPM signature
against a trusted Fedora key as well as the target binding, following the
existing `docs/images/nvidia-open-source-build.md` lab procedure in the
workspace. The legacy fixed-pin invocation remains available for recipe
verification.

`nvidia-open-candidate.yml` defines a build-and-verify job, not an admission
producer. It has no repository variable configuration. It runs only on a
manual dispatch of canonical `main`, with the fixed recipe pin
`7.3.6-300.fc45.x86_64`. That pin is not evidence of support for an `images`
target. The workflow does not construct a target identity or emit an admission
archive. The interface for an authenticated, immutable `images` target is
deferred; admission, signing, and promotion stay in `images`.

The job verifies the vendor `.run`, open source tarball and kernel-devel RPM
against their SHA-256 pins. The RPM's signed Koji URL is not an RPM signature
check. The vendor manifest bytes are unchanged so the recipe's runtime
`.build-info` manifest hash stays the same.

The job prepares a Fedora toolchain from a digest-pinned base before mounting
any driver inputs. The DNF dependencies still resolve from moving Fedora
repositories. The job records the resolved RPM set and compiler versions in
private scratch; no verified compatible toolchain pin is established for
this kernel. Compilation, extraction and packaging run as a non-root user
in a network-disabled container. The job logs only check status and removes
its private recipe outputs, hashes and toolchain inventory on exit. No
artifact, cache of driver bytes, relay or R2 write is configured.

On failure, a fixed status can point to toolchain inventory, module build,
module checksum, or vendor packaging without logging recipe output. Docker
startup or interruption may leave no trustworthy phase. Phase labels are
diagnostic hints, not authenticated proof.

Vendor packaging failures can report preconditions, pinned inputs, extraction,
payload validation and staging, archive creation, or final verification and
move. If no recognized subphase is available, the log reports that instead.
The hosted wrapper still suppresses subcommand output.

Extraction diagnostics distinguish setup before the command, a zero status
followed by a failed marker write, and selected nonzero statuses. A `124`
status is consistent with GNU `timeout` expiring, but the installer can also
return `124` itself. None of these labels proves the cause.

Set `vendor_integrity_only` to opt into a standalone `--check` run. The job
still verifies all pinned inputs and prepares the same sandbox, but it runs
only the launcher check on the read-only vendor input. The default still
runs both recipes. `--check` evaluates CRC even where extraction can skip
it, and success does not establish that optional MD5 ran. A reported status
`2` is consistent with a launcher checksum mismatch, not proof of the
historical failure. Other failures remain unclassified.

Set `compare_extraction` instead of `vendor_integrity_only` for one paired
trial. The first container builds modules and verifies its `SHA256SUMS`;
the second skips that stage. Both use the same image and input pins and
stop after the normal extraction step, before payload checks or packaging.
The wrapper confirms container removal and discards the entire work tree
between arms. A setup, parity, or cleanup failure makes the trial
inconclusive. It does not measure capacity or reset host caches.

If only the with-module arm fails, the preceding module stage is a factor
to reproduce, not evidence of a capacity cause. If both fail, retained
module state was not required in this trial. If both pass, the failure did
not reproduce. A failure only in the without-module arm does not support
the module-state hypothesis.

The existing packaging checks still verify the vendor `LICENSE`. This job
does not collect or independently hash a complete set of original notices
(including the acknowledgement, GPU-list license and module `COPYING`).
It does not build `source-and-notices.tar.gz` or establish notice completeness.
The offline fixtures do not prove a hosted build, reproducible module bytes,
kernel ABI compatibility or ASUS behavior. A real hosted recipe check
requires a later explicit dispatch.

With PyYAML installed, replay the workflow contract and inline shell syntax
checks without starting a build:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s .github/tests -p test_nvidia_workflow.py
```

## Private relay client

From a GitHub Actions job with `id-token: write`, upload the packed archive:

```sh
python3 extensions/nvidia-open/bin/relay-upload.py candidate.tar \
  --relay-url https://relay.example.org --audience YOUR_RELAY_AUDIENCE
```

The audience must match the Worker's `OIDC_AUDIENCE`. The client obtains a new
GitHub OIDC token for every request. It uses a single PUT up to 8 MiB and
multipart above that size, with 8 MiB parts by default. `--part-size` and
`--max-single-put-bytes` accept byte counts up to 50 MiB when a deployment
requires different limits. HTTP is rejected except for explicitly enabled local
testing with `--allow-local-http`. A failed upload is not automatically retried:
the attempt may be locked or require operator reconciliation.

## Synthetic driver CI

To replay the source-only CI pilot from the repository root, run:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests/driver-ci -v
```

The test-only fixture lives outside `extensions/`. The reproducibility test
compiles and packs two copies in separate Python processes with different
temporary paths, source mtimes, and hash seeds. It compares the archive bytes
and SHA-256 for the same Python toolchain, not across Python versions.

Before any simulated write, intake checks the receipt's run, attempt, archive
SHA-256, and size. It accepts only a canonical USTAR with two regular members
and checks the embedded identity against the expected driver, upstream and
its version, package revision, pinned source SHA-256, and exact target
(image digest, kernel, architecture, and kernel-devel identity). The run and
attempt live only in the receipt so artifact bytes stay identical across retries.

Intake writes both objects to an in-memory stand-in for R2 and reads them
back before inserting the catalog entry. An identical retry can finish after
a partial write; a conflict never replaces existing bytes. A failed write,
readback, or catalog conflict can leave unlisted fixture objects.

This test does not authenticate a producer, use R2 or a live catalog, build
NVIDIA or Workstation binaries, or publish anything.
