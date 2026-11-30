#!/usr/bin/env bash
set -euo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
scratch=$(mktemp -d -- "${RUNNER_TEMP:?}/nvidia-recipe.XXXXXXXX")
tag="luminus-nvidia-verify:${scratch##*.}"

cleanup() {
    local status=$?
    if [[ -s $scratch/container-id ]]; then
        docker rm -f "$(cat "$scratch/container-id")" > /dev/null 2>&1 || true
    fi
    docker image rm -f "$tag" > /dev/null 2>&1 || true
    if ! rm -rf -- "$scratch" > /dev/null 2>&1; then
        printf '%s\n' 'Could not remove verification scratch.' >&2
        exit 1
    fi
    return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

check() {
    local label=$1
    shift
    if "$@" > /dev/null 2>&1; then
        printf '%s: passed\n' "$label"
    else
        printf '%s: failed\n' "$label" >&2
        return 1
    fi
}

mkdir -- "$scratch/inputs" "$scratch/work"
check 'Input verification' python3 "$here/ci-fetch.py" "$scratch/inputs"
kernel=$(python3 "$here/ci-fetch.py" --kernel)

check 'Fedora toolchain setup' docker build --platform linux/amd64 --tag "$tag" - <<'DOCKERFILE'
FROM registry.fedoraproject.org/fedora@sha256:9a25fbd290b867469a9da1ba235b81a41fdde57e007532efb25c34ccde0442ed
RUN dnf -y --setopt=install_weak_deps=False install gcc gcc-c++ make binutils rpm cpio kmod \
    tar gzip bc flex bison perl-interpreter elfutils-libelf-devel openssl-devel \
    diffutils findutils python3 dwarves && dnf clean all
DOCKERFILE

check 'Offline recipe verification' \
    docker run --rm --platform linux/amd64 --network none --log-driver none \
    --cap-drop ALL --security-opt no-new-privileges --read-only \
    --tmpfs /tmp:rw,nosuid,nodev,mode=1777 --env HOME=/tmp \
    --user "$(id -u):$(id -g)" --cidfile "$scratch/container-id" \
    --mount "type=bind,src=$here/..,dst=/recipe,readonly" \
    --mount "type=bind,src=$scratch/inputs,dst=/inputs,readonly" \
    --mount "type=bind,src=$scratch/work,dst=/work" \
    "$tag" bash -euo pipefail -c '
        umask 077
        export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
        rpm -qa --qf "%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n" |
            sort > /work/toolchain-rpms.txt
        gcc --version > /work/toolchain-gcc.txt
        g++ --version > /work/toolchain-gxx.txt
        mkdir /work/modules /work/vendor
        modules=$(bash /recipe/bin/build-modules.sh \
            /inputs/open-gpu-kernel-modules-620.70.06.tar.gz \
            "/inputs/kernel-devel-$1.rpm" /work/modules "$1")
        (cd -- "$modules" && sha256sum --check --strict SHA256SUMS)
        bash /recipe/bin/build-candidate.sh \
            /inputs/NVIDIA-Linux-x86_64-620.70.06.run /work/vendor
    ' verify "$kernel"
