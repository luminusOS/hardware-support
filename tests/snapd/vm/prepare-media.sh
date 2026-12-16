#!/usr/bin/bash
set -Eeuo pipefail
umask 077
export LC_ALL=C

if [[ $# != 1 || $1 != /* || $1 == *,* || $1 =~ [[:cntrl:]] || -e $1 || -L $1 ]]; then
    printf '%s\n' 'usage: prepare-media.sh /new/absolute/directory' >&2
    exit 2
fi
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
if [[ -n ${FEDORA_MIRROR:-} ]]; then
    mirrors=("$FEDORA_MIRROR")
else
    mirrors=(https://fedora.c3sl.ufpr.br/linux https://mirrors.rit.edu/fedora/fedora/linux)
fi
if [[ -n ${FEDORA_CACHE:-} && ( $FEDORA_CACHE != /* || ! -d $FEDORA_CACHE ) ]]; then
    printf '%s\n' 'FEDORA_CACHE must be an absolute directory' >&2
    exit 2
fi
command -v curl >/dev/null
command -v createrepo_c >/dev/null
stage=$(mktemp -d -- "$1.tmp.XXXXXXXX")
trap 'rm -r -- "$stage"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cd -- "$stage"
mkdir rpms-fedora extra
cp /usr/share/pki/rpm-gpg/RPM-GPG-KEY-fedora-45-primary fedora.gpg
printf '%s\n' '846912c73a910dab32da8ef0c0d68cb89d11ff514f598d2d1dd96d04d58b2425  fedora.gpg' | sha256sum --check --status
printf '%s  %s\n' 44345441a894ff23c322ba8ed61f81c4e2171d6f9ee892cdb3f6ec9dbcdd9894 \
    "$root/rpm-manifest.sha256" | sha256sum --check --status

fetch_fedora_file() {
    local output=$1 name=${1##*/} mirror path
    shift
    if [[ -n ${FEDORA_CACHE:-} && -f $FEDORA_CACHE/$name && ! -L $FEDORA_CACHE/$name ]]; then
        cp -- "$FEDORA_CACHE/$name" "$output"
        return
    fi
    for mirror in "${mirrors[@]}"; do
        for path in "$@"; do
            if curl --disable --fail --location --silent --proto '=https' --proto-redir '=https' \
                    --connect-timeout 15 --retry 2 --output "$output" "$mirror/$path"; then
                return
            fi
        done
    done
    printf 'Cannot fetch %s from the configured Fedora mirrors\n' "$name" >&2
    return 1
}

fetch_fedora_rpm() {
    local name=${2##*/}
    local path=Packages/${name:0:1}/$name
    fetch_fedora_file "$2" "releases/45/Everything/x86_64/os/$path" "updates/45/Everything/x86_64/$path"
    printf '%s  %s\n' "$1" "$2" | sha256sum --check
}

for name in Fedora-Cloud-45-1.4-x86_64-CHECKSUM Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2; do
    fetch_fedora_file "$name" "releases/45/Cloud/x86_64/images/$name"
done
printf '%s  %s\n' 50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0 \
    Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2 | sha256sum --check --status
while read -r digest path; do
    fetch_fedora_rpm "$digest" "$path"
done < "$root/rpm-manifest.sha256"
fetch_fedora_rpm 6c7f55708b60803f327a33ab16359f6437c5106f69d572e8639fcb5eae9a8602 \
    extra/python3-gobject-base-3.58.0-6.fc45.x86_64.rpm
fetch_fedora_rpm d2e6a43bdb0d1e14b5664bc91af3315a6df089410266f8e46edc761bd69d7450 \
    extra/systemd-container-262-3.fc45.x86_64.rpm
createrepo_c --general-compress-type gz --outputdir . rpms-fedora
mv repodata rpm-repodata
cd -- "$root"
mv --no-clobber -T -- "$stage" "$1"
[[ ! -e $stage ]]
trap - EXIT
sha256sum "$1/rpm-repodata/repomd.xml"
