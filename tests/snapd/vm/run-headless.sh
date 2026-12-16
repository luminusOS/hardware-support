#!/usr/bin/bash
set -Eeuo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
exec /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C HOME="$root" \
  PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -I -B "$root/launch-preflight.py" "$@"
