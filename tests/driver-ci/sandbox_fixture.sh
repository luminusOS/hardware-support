set -euo pipefail

require() {
    local description=$1
    shift
    if ! "$@"; then
        printf 'Sandbox assertion failed: %s\n' "$description" >&2
        exit 1
    fi
}

[[ "$EUID" != 0 && "$EUID" == "$1" && "$(id -g)" == "$2" ]] ||
    { echo 'Unexpected sandbox user or group' >&2; exit 1; }
shift 2
for name; do
    require "absent $name" test ! -v "$name"
done

capabilities=()
while read -r key value _; do
    case "$key" in
        CapInh:|CapPrm:|CapEff:|CapBnd:|CapAmb:)
            require "zero $key" test "$value" = 0000000000000000
            capabilities+=("$key");;
        NoNewPrivs:)
            require "no new privileges" test "$value" = 1
            no_new_privs=1;;
    esac
done < /proc/self/status
require "all capability sets" test "${#capabilities[@]}" = 5
require "no-new-privileges status present" test "${no_new_privs:-0}" = 1

mapfile -t interfaces < /proc/net/dev
require "exactly one network interface" test "${#interfaces[@]}" = 3
[[ "${interfaces[2]}" =~ ^[[:space:]]*lo: ]] ||
    { echo 'Only loopback may be present' >&2; exit 1; }

readonly_mounts=()
while read -r _ _ _ _ path options _; do
    case "$path" in
        /|/fixture-input)
            require "read-only $path" test "${options%%,*}" = ro
            readonly_mounts+=("$path");;
        /fixture-output)
            require "writable $path" test "${options%%,*}" = rw
            output_mount=1;;
    esac
done < /proc/self/mountinfo
require "both read-only mounts" test "${#readonly_mounts[@]}" = 2
require "output mount present" test "${output_mount:-0}" = 1
require "synthetic input" test "$(</fixture-input/canary)" = synthetic-input
printf 'synthetic-sandbox-result\n' > /fixture-output/result.txt
