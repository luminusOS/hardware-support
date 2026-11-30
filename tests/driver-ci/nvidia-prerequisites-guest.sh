#!/bin/sh
umask 077
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
exec 2>/dev/null

probe_empty_file() (
    if ! probe=$(mktemp "$1/empty.XXXXXXXX") || [ -L "$probe" ] || [ ! -f "$probe" ] ||
        [ -s "$probe" ] || ! { exec 3<"$probe"; } ||
        ! chmod +x "$probe" >/dev/null; then
        printf '%s\n' 'create/chmod failed'
        return
    fi
    "$probe" >/dev/null 3<&-
    status=$?
    if [ -L "$probe" ] || [ ! -f "$probe" ] || [ -s "$probe" ] ||
        ! [ "$probe" -ef /proc/self/fd/3 ]; then
        printf '%s\n' 'direct-exec failed'
        return
    fi
    case $status in
        0) printf '%s\n' pass ;;
        126) printf '%s\n' 'direct-exec returned 126' ;;
        *) printf '%s\n' 'direct-exec failed' ;;
    esac
)

probe_empty_file /tmp
if mkdir -m 700 /work/exec-probe >/dev/null; then
    probe_empty_file /work/exec-probe
else
    printf '%s\n' 'create/chmod failed'
fi

for utility in grep mkdir mktemp chmod rm uname tail cksum awk zstd tar id chown md5sum cut head; do
    if command -v "$utility" >/dev/null; then
        printf '%s\n' present
    else
        printf '%s\n' missing
    fi
done
