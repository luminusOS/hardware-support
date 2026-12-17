# Experimental snapd system extension

This recipe builds `luminusos-snapd.raw` for x86-64 Fedora 45. It leaves the
base RPM database alone. The image contains the files under `/usr` needed to
run snapd. The Fedora SELinux policy travels separately so a consumer can
load it before activation and withdraw it after stopping the daemon.

Use the [offline guest](../../tests/snapd/) to exercise the full lifecycle.
The recipe has no signing or distribution step. Only use the output in a
disposable guest. The Fedora policy has permissive snapd domains even when
global SELinux enforcement is on.

## Inputs

The producer accepts `snapd`, `snap-confine` and `snapd-selinux` at
`2.77.1-0.fc45` with epoch zero. The first two packages must be x86-64.
The policy package must be noarch. The producer copies each RPM into private
storage, requires the Fedora 45 signature and verifies both the header and
payload digests. It compares the cpio contents with the RPM file metadata
without running scriptlets.

Use Python 3.11 or later, rpm, rpmkeys, rpm2cpio and squashfs-tools. The
SquashFS tools must support the tar input and binary pseudo-file output
formats used on Fedora 45. Run `just test-snapd` at the repository root.

## Build in the offline guest

Run these commands from the repository root in an isolated Fedora 45 guest
that has the verified input disk mounted at `/mnt/snapd_lab`. The VM test
stages the same scripts directly on the input disk.

```bash
set -euo pipefail
umask 077
media=/mnt/snapd_lab
out=$(mktemp -d)
producer=(python3 -I -B extensions/snapd/producer.py)
key="$media/fedora45.asc"
policy="$media/rpms/snapd-selinux-2.77.1-0.fc45.noarch.rpm"
inputs=(--fedora-key "$key"
        --rpm "$media/rpms/snap-confine-2.77.1-0.fc45.x86_64.rpm"
        --rpm "$media/rpms/snapd-2.77.1-0.fc45.x86_64.rpm"
        --rpm "$policy")
"${producer[@]}" measurement-request --base / "${inputs[@]}" > "$out/request.json"
"${producer[@]}" export-policy --fedora-key "$key" --rpm "$policy" \
    --output "$out/snappy.pp.bz2"
```

The request binds the exact RPMs, compressed policy and OS release to the
paths, file types and capabilities in the future image. The collector needs
the matching policy active in the guest. The VM test owns the policy load
and removal. With that policy loaded, continue in the same shell.

```bash
python3 -I -B tests/snapd/collector/cli.py measure \
    --request "$out/request.json" --output "$out/labels.json"
"${producer[@]}" build "${inputs[@]}" --os-release "$(realpath /etc/os-release)" \
    --expect-request "$out/request.json" --selinux-labels "$out/labels.json" \
    --output-dir "$out/build"
```

The producer rejects a changed request. It removes RPM database paths,
generates the extension release from the target OS and gives only
`snap-confine` the expected file capabilities. It streams the tree to
SquashFS with fixed timestamps and checks the finished image against the
expected contents, modes and extended attributes. Omitting the label map
is useful for synthetic build tests. Such an image lacks SELinux labels.

## Hosted testing candidate

Use the [feature handoff](../../docs/candidate-handoff.md#testing-features)
with `feature_id=snapd`. The build image uses the pinned Fedora 45 base
and the release repository. It checks the key and three RPM digests,
authenticates the policy RPM and compiles its module into the container's
policy store without loading it into the kernel.

The offline recipe sets `SYSEXT_LEVEL` to the requested Workstation
version. It predicts the file labels, checks them against the compiled
policy with `setfiles` and verifies the two executable types before
building the image. This check covers the Fedora 45 policy used for the
build. Test activation and withdrawal on the target Workstation before
distributing a candidate. The hosted job never installs snapd on a host.

## Local candidate

The [candidate recipe](recipe.json) names the image, the RPM inventory
and the separate policy. Supply the producer and target identity JSON
from the build being evaluated as described in the
[handoff contract](../../docs/candidate-handoff.md).

```bash
python3 scripts/local-feature-candidate.py --recipe extensions/snapd/recipe.json \
    --producer "$producer_json" --target "$target_json" \
    --payload "inventory.json=$out/build/inventory.json" \
    --payload "luminusos-snapd.raw=$out/build/luminusos-snapd.raw" \
    --payload "snappy.pp.bz2=$out/snappy.pp.bz2" \
    --output "$out/snapd.tar"
```

The Workstation consumer owns admission and release. Preparing a local
archive does not register snapd as a downloadable feature.
