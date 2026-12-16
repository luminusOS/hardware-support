# Offline snapd lifecycle test

Run `just test-snapd` for the local tests. The commands below additionally
build the [snapd extension](../../extensions/snapd/) inside a disposable
Fedora Cloud guest. The guest has no network interface. Its writable disk
is a QEMU snapshot that survives one reboot and disappears at shutdown.

## Prepare the inputs

Use a Fedora 45 x86-64 host with access to KVM, 4 GiB of RAM for the guest
and space for the downloads and temporary disks. The launcher expects the
Fedora 45 versions of Python, Bubblewrap, RPM, GnuPG, QEMU, e2fsprogs and
dosfstools under `/usr`. The media helper also needs Bash, curl, coreutils,
`createrepo_c` and the Fedora 45 key from `fedora-gpg-keys`.

From the repository root, create a private directory with a short path.

```bash
set -euo pipefail
umask 077
out=$(mktemp -d /tmp/luminus-snapd.XXXXXXXX)
tests/snapd/vm/prepare-media.sh "$out/media"
```

This step downloads Fedora Cloud 45 and the exact RPMs for the guest and
builds a local repository. Set `FEDORA_CACHE` to an absolute directory
containing previously downloaded files by basename, or `FEDORA_MIRROR` to
an HTTPS mirror root ending in `/linux`. Missing cache entries are fetched.
A different package version or a digest mismatch cannot substitute for a
missing input.

## Run the guest

Check that the repository digest below matches the one printed by the
media helper. It can vary between runs of `createrepo_c`. The second
digest pins the guest exporter in this checkout.

```bash
repo=$(sha256sum "$out/media/rpm-repodata/repomd.xml" | cut -d' ' -f1)
tests/snapd/vm/run-headless.sh --approve-boot --exercise \
    --inputs-dir "$out/media" --repomd-sha256 "$repo" \
    --guest-sha256 da9f93bce6733c78b42c20e3f378bb3ba4fb30e1fa9e9f081e00924f6e746a73 \
    --output "$out/request.json"
sha256sum "$out/request.json"
```

The launcher checks the Fedora signature on the image checksum, verifies
the input RPMs and stages the pinned sources on a read-only disk. Omit
`--exercise` to export just the measurement request in a single boot.
Each run needs a new output filename in a directory with mode 0700.

The full run checks that `updatectl enable --now snapd` makes the daemon and
user session available. The guest builds a local base snap and an app snap,
installs both offline and runs the app as `fedora`. After
`updatectl disable --now snapd`, it checks that the services, sockets,
mounts and separate SELinux policy are gone. The second boot checks that
the feature stays disabled and the saved user and system data survive.
Look for `exercise: rebooted` and `PASS; request accepted`. With these
inputs the request lists 297 paths and has SHA-256
`9cba67edef1f634170053f0b0e7120723e3458cea9e54434291c1ab5c3edcff0`.

Global SELinux enforcement stays on. Fedora ships permissive domains in
the snapd policy. The guest uses a test catalog, a single user session and
known local snaps. The guest helper in `prep/exercise.py` installs the
fixtures from `units/` and sets `RemoveOnStop=yes` on test sockets at
runtime. This run does not exercise the Snap Store, multiple simultaneous
users or Workstation distribution.

Once QEMU exits and you have finished inspecting the request, remove the
private directory created above to discard the media and results.

```bash
rm -r -- "${out:?}"
```
