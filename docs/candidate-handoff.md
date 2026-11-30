# Candidate handoff to `images`

The local NVIDIA command is a producer step, not an admission or release
interface. Its checksums detect corruption; they do not authenticate the
producer. The following requirements apply before connecting a hosted
producer to `images`.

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
