#!/bin/sh
umask 077
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
exec 2>/dev/null

probe_empty_file() {
    if ! probe=$(mktemp "$1/empty.XXXXXXXX") || [ ! -f "$probe" ] || [ -s "$probe" ] ||
        ! chmod +x "$probe" >/dev/null; then
        printf '%s\n' 'create/chmod failed'
    elif "$probe" >/dev/null; then
        printf '%s\n' pass
    else
        printf '%s\n' 'direct-exec failed'
    fi
}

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
