#!/usr/bin/env bash
set -euo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
scratch=$(mktemp -d -- "${RUNNER_TEMP:?}/decoder-probe.XXXXXXXX")
stock="luminus-decoder-probe:stock-${scratch##*.}"
explicit="luminus-decoder-probe:zstd-${scratch##*.}"

cleanup() {
    docker image rm "$explicit" "$stock" >/dev/null 2>&1 || true
    if ! rmdir -- "$scratch" >/dev/null 2>&1; then
        printf '%s\n' 'Decoder probe scratch cleanup: failed' >&2
        exit 1
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

build_stock() {
    docker build --platform linux/amd64 --tag "$stock" - <<'DOCKERFILE'
FROM registry.fedoraproject.org/fedora@sha256:9a25fbd290b867469a9da1ba235b81a41fdde57e007532efb25c34ccde0442ed
RUN dnf -y --setopt=install_weak_deps=False install gcc gcc-c++ make binutils rpm cpio kmod \
    tar gzip bc flex bison perl-interpreter elfutils-libelf-devel openssl-devel \
    diffutils findutils python3 dwarves && dnf clean all
DOCKERFILE
}

build_explicit() {
    docker build --platform linux/amd64 --tag "$explicit" - <<DOCKERFILE
FROM $stock
RUN dnf -y --setopt=install_weak_deps=False install zstd && dnf clean all
DOCKERFILE
}

probe_image() {
    docker run --rm --pull never --platform linux/amd64 --network none --log-driver none \
        --cap-drop ALL --security-opt no-new-privileges --read-only \
        --tmpfs /tmp:rw,nosuid,nodev,mode=1777 --env HOME=/tmp \
        --user "$(id -u):$(id -g)" \
        --mount "type=bind,src=$here,dst=/recipe,readonly" \
        "$1" python3 -B /recipe/decoder_probe.py
}

printf '%s\n' 'Decoder probe: recreating the toolchain recipe, not the historical image'
if ! build_stock >/dev/null 2>&1; then
    printf '%s\n' 'Stock toolchain recreation: failed' >&2
    exit 1
fi
status=0
probe_image "$stock" >/dev/null 2>&1 || status=$?
case $status in
    60) printf '%s\n' 'Stock: zstd available on PATH'; exit 0 ;;
    61) printf '%s\n' 'Stock: zstd unavailable; direct temporary execution passed'; exit 0 ;;
    62) printf '%s\n' 'Stock: zstd unavailable; direct temporary execution denied' ;;
    *) printf '%s\n' 'Stock: probe inconclusive' >&2; exit 1 ;;
esac

if ! build_explicit >/dev/null 2>&1; then
    printf '%s\n' 'Explicit zstd toolchain recreation: failed' >&2
    exit 1
fi
status=0
probe_image "$explicit" >/dev/null 2>&1 || status=$?
case $status in
    60) printf '%s\n' 'Explicit zstd: zstd available on PATH' ;;
    61|62) printf '%s\n' 'Explicit zstd: zstd unavailable on PATH' >&2; exit 1 ;;
    *) printf '%s\n' 'Explicit zstd: probe inconclusive' >&2; exit 1 ;;
esac
