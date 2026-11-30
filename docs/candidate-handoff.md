# Candidate handoff to `images`

The NVIDIA build is a producer step, not an admission or release interface.
Its checksums detect corruption; they do not authenticate the producer.

1. **Freeze the target.** `images` supplies the target image build, OCI
   platform manifest digest, architecture, kernel release and verified
   `kernel-devel` identity from the frozen candidate. A moving tag, the
   runner's active kernel, or just the NVIDIA driver version is not a target
   identity.
2. **Build and record.** `hardware-support` records the exact producer repo,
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

## Hosted NVIDIA recipe verification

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
