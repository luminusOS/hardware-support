#!/usr/bin/env bash
set -euo pipefail
umask 077
exec 3>&2 2>/dev/null

scratch=
tag=
image_ready=0
run_attempted=0
findings=()
probe_failed=0

remove_container() {
    local cid_file=$scratch/container-id cid remaining removal_status=0
    [[ -f $cid_file && ! -L $cid_file && $(stat -c %s -- "$cid_file") == 64 ]] || return 1
    IFS= read -r -N 64 cid < "$cid_file" || return 1
    [[ $cid =~ ^[0-9a-f]{64}$ ]] || return 1
    remaining=$(docker container ls --all --quiet --no-trunc --filter "id=$cid") || return 1
    [[ -n $remaining ]] || return 0
    docker rm -f "$cid" >/dev/null || removal_status=$?
    remaining=$(docker container ls --all --quiet --no-trunc --filter "id=$cid") || return 1
    [[ -z $remaining && $removal_status == 0 ]]
}

finish() {
    local status=$1 cleaned=0 teardown_unconfirmed=0
    trap - EXIT
    if [[ -n $scratch ]]; then
        if (( run_attempted )) && ! remove_container; then
            teardown_unconfirmed=1
        else
            rm -rf -- "$scratch" || cleaned=1
        fi
        if ! docker image rm -f "$tag" >/dev/null && (( image_ready )); then
            cleaned=1
        fi
    fi
    if (( teardown_unconfirmed )); then
        printf '%s\n' 'Recreated image: teardown inconclusive' >&3
        exit 1
    fi
    if (( status || cleaned )); then
        printf '%s\n' 'Recreated image: probe inconclusive' >&3
        exit 1
    fi
    printf 'Recreated image: %s\n' "${findings[@]}"
    exit "$probe_failed"
}
trap 'finish "$?"' EXIT
trap 'exit 1' HUP INT TERM

scratch=$(mktemp -d -- "${RUNNER_TEMP:?}/nvidia-prerequisites.XXXXXXXX")
tag="luminus-nvidia-prerequisites:${scratch##*.}"
mkdir -- "$scratch/work"
guest=$(<"${BASH_SOURCE[0]%/*}/nvidia-prerequisites-guest.sh")

docker build --platform linux/amd64 --tag "$tag" - >/dev/null <<'DOCKERFILE'
FROM registry.fedoraproject.org/fedora@sha256:9a25fbd290b867469a9da1ba235b81a41fdde57e007532efb25c34ccde0442ed
RUN dnf -y --setopt=install_weak_deps=False install gcc gcc-c++ make binutils rpm cpio kmod \
    tar gzip bc flex bison perl-interpreter elfutils-libelf-devel openssl-devel \
    diffutils findutils python3 dwarves && dnf clean all
DOCKERFILE
image_ready=1

run_attempted=1
results=$(docker run --rm --pull never --platform linux/amd64 --network none --log-driver none \
    --cap-drop ALL --security-opt no-new-privileges --read-only \
    --tmpfs /tmp:rw,nosuid,nodev,mode=1777 --env HOME=/tmp \
    --user "$(id -u):$(id -g)" --cidfile "$scratch/container-id" \
    --mount "type=bind,src=$scratch/work,dst=/work" \
    "$tag" sh -c "$guest")
mapfile -t lines <<< "$results"
utilities=(grep mkdir mktemp chmod rm uname tail cksum awk zstd tar id chown md5sum cut head)
(( ${#lines[@]} == ${#utilities[@]} + 2 ))
index=0
for location in /tmp /work; do
    case ${lines[index]} in
        pass) ;;
        'create/chmod failed'|'direct-exec failed') probe_failed=1 ;;
        'direct-exec returned 126') if [[ $location == /work ]]; then probe_failed=1; fi ;;
        *) exit 1 ;;
    esac
    findings+=("$location empty-file probe: ${lines[index]}")
    (( index += 1 ))
done
for utility in "${utilities[@]}"; do
    case ${lines[index]} in
        present) ;;
        missing) probe_failed=1 ;;
        *) exit 1 ;;
    esac
    findings+=("$utility: ${lines[index]}")
    (( index += 1 ))
done
