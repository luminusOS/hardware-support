#!/usr/bin/env bash
set -euo pipefail
umask 077

integrity_only=${NVIDIA_VENDOR_INTEGRITY_ONLY-false}
case $integrity_only in
    true|false) ;;
    *) printf '%s\n' 'Vendor integrity selection: invalid' >&2; exit 1 ;;
esac

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
scratch=$(mktemp -d -- "${RUNNER_TEMP:?}/nvidia-recipe.XXXXXXXX")
tag="luminus-nvidia-verify:${scratch##*.}"
image_ready=0

cleanup() {
    local status=$? cid=
    if [[ -f $scratch/container-id && ! -L $scratch/container-id ]]; then
        IFS= read -r -n 65 cid < "$scratch/container-id" || true
        if [[ ! $cid =~ ^[0-9a-f]{64}$ ]] || ! docker rm -f "$cid" > /dev/null 2>&1; then
            printf '%s\n' 'Verification container cleanup: not confirmed (may already be removed)' >&2
        fi
    fi
    if ! docker image rm -f "$tag" > /dev/null 2>&1 && (( image_ready )); then
        printf '%s\n' 'Verification image cleanup: not confirmed' >&2
    fi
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
image_ready=1

run_offline() {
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
        if [[ $2 == true ]]; then
            cd /work
            status=0
            timeout "${EXTRACT_TIMEOUT:-420}" sh /inputs/NVIDIA-Linux-x86_64-620.70.06.run --check ||
                status=$?
            case $status in
                0) exit 0 ;;
                2) exit 57 ;;
                *) exit 1 ;;
            esac
        fi
        phase=40
        phase_failure() {
            local status=$?
            if (( status != 0 )); then
                exit "$phase"
            fi
        }
        trap phase_failure EXIT
        rpm -qa --qf "%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n" |
            sort > /work/toolchain-rpms.txt
        gcc --version > /work/toolchain-gcc.txt
        g++ --version > /work/toolchain-gxx.txt
        phase=41
        mkdir /work/modules /work/vendor
        modules=$(bash /recipe/bin/build-modules.sh \
            /inputs/open-gpu-kernel-modules-620.70.06.tar.gz \
            "/inputs/kernel-devel-$1.rpm" /work/modules "$1")
        phase=42
        (cd -- "$modules" && sha256sum --check --strict SHA256SUMS)
        phase=43
        if NVIDIA_RECIPE_PHASE_STATUS=1 bash /recipe/bin/build-candidate.sh \
            /inputs/NVIDIA-Linux-x86_64-620.70.06.run /work/vendor; then
            exit 0
        else
            status=$?
            case $status in
                44|45|46|47|48|49|50|51|52|53|54|55|56) phase=$status ;;
            esac
            exit "$status"
        fi
    ' verify "$kernel" "$integrity_only"
}

status=0
run_offline > /dev/null 2>&1 || status=$?
if [[ $integrity_only == true ]]; then
    case $status in
        0) printf '%s\n' 'Vendor integrity check: passed (optional MD5 may not have run)'; exit 0 ;;
        57) printf '%s\n' 'Vendor integrity check: failed (launcher reported status 2)' >&2 ;;
        *) printf '%s\n' 'Vendor integrity check: failed (other or unknown failure)' >&2 ;;
    esac
    exit 1
fi

if (( status == 0 )); then
    printf '%s\n' 'Offline recipe verification: passed'
else
    # Docker exit codes are diagnostic hints, not evidence of guest provenance.
    case $status in
        40) phase_label='toolchain inventory' ;;
        41) phase_label='module build' ;;
        42) phase_label='module checksum' ;;
        43) phase_label='vendor packaging: no trustworthy subphase reported' ;;
        44) phase_label='vendor packaging: preconditions' ;;
        45) phase_label='vendor packaging: pinned inputs' ;;
        46) phase_label='vendor packaging: extraction command status unknown' ;;
        47) phase_label='vendor packaging: payload validation and staging' ;;
        48) phase_label='vendor packaging: archive creation' ;;
        49) phase_label='vendor packaging: final verification and move' ;;
        50) phase_label='vendor packaging: extraction command not reached' ;;
        51) phase_label='vendor packaging: extraction command returned zero; marker write failed' ;;
        52) phase_label='vendor packaging: extraction command returned 124' ;;
        53) phase_label='vendor packaging: extraction command returned 125' ;;
        54) phase_label='vendor packaging: extraction command returned 126' ;;
        55) phase_label='vendor packaging: extraction command returned 127' ;;
        56) phase_label='vendor packaging: extraction command returned another nonzero status' ;;
        125|126|127) phase_label='Docker startup or invocation; no trustworthy phase reported' ;;
        *) phase_label='no trustworthy phase reported' ;;
    esac
    printf 'Offline recipe verification: failed (%s)\n' "$phase_label" >&2
    exit 1
fi
