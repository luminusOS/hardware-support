#!/usr/bin/env python3
import pathlib
import struct
import subprocess
import sys

wrapper = """#!/usr/bin/bash
exec > /dev/null 2>&1
phase=${1:-first}
finish() {
  rc=$?
  trap - EXIT
  exec 3>&-
  if [ "$rc" = 0 ] && [ "$phase" = first ] && [ -f /var/lib/luminusos/snapd-lab-boot ]; then
    /usr/bin/sync
    /usr/bin/systemctl reboot --no-block
    return
  fi
  printf 'SNAPDLAB_BASE_EXIT=%s\\n' "$rc" > /dev/ttyS0
  /usr/bin/sync
  /usr/bin/systemctl poweroff --no-block
}
trap finish EXIT
set -eu
/usr/bin/systemctl mask --runtime --now serial-getty@ttyS0.service
if [ "$phase" = first ]; then
/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -c 'import shutil; import os, sys; all(os.access(p, os.R_OK | os.X_OK) for p in os.environ["PATH"].split(":")) or sys.exit(1); a = shutil.which("gpg"); b = shutil.which("rpm2cpio"); print(f"LUMINUS_LAB_TOOLS gpg={int(a is not None)} rpm2cpio={int(b is not None)}")' > /dev/ttyS0 2>/dev/null || :
fi
mkdir -p /mnt/snapd_lab
mount -t ext4 -o ro,noload LABEL=SNAPDLAB /mnt/snapd_lab
if [ "$phase" = recheck ]; then
  /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 /mnt/snapd_lab/prep/exercise.py --recheck 3> /dev/ttyS0
elif { exec 3> /dev/ttyS0; } 2>/dev/null; then
  /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 /mnt/snapd_lab/prep/guest_export.py --confirm-laboratory-stage-channel
else
  /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 /mnt/snapd_lab/prep/guest_export.py
fi
"""
user_data = ("#cloud-config\nwrite_files:\n"
             "- path: /var/lib/snapd_lab-wrapper.sh\n"
             "  permissions: '0700'\n"
             "  content: |\n" +
             "".join("    " + line + "\n" for line in wrapper.splitlines()) +
             "runcmd:\n"
             "- [/usr/bin/bash, /var/lib/snapd_lab-wrapper.sh]\n").encode()
if sys.argv[1:] == ["--print-user-data"]:
    sys.stdout.buffer.write(user_data)
    sys.exit(0)
if len(sys.argv) != 2:
    raise SystemExit("usage: make-cidata.py OUTPUT")
dest = pathlib.Path(sys.argv[1])
files = [("user-data", b"USERDA~1   ", user_data),
         ("meta-data", b"METADA~1   ", b"instance-id: snapd_lab-preflight\n")]
with dest.open("xb") as f:
    f.truncate(4 * 1024 * 1024)
subprocess.run(["mkfs.fat", "-F", "12", "-n", "CIDATA", str(dest)], check=True,
               stdout=subprocess.DEVNULL)
with dest.open("r+b") as f:
    disk = bytearray(f.read())
    sector = struct.unpack_from("<H", disk, 11)[0]
    cluster_sectors = disk[13]
    reserved = struct.unpack_from("<H", disk, 14)[0]
    fat_count = disk[16]
    root_entries = struct.unpack_from("<H", disk, 17)[0]
    fat_sectors = struct.unpack_from("<H", disk, 22)[0]
    fat_start = reserved * sector
    root_start = (reserved + fat_count * fat_sectors) * sector
    data_start = root_start + ((root_entries * 32 + sector - 1) // sector) * sector
    cluster_size = sector * cluster_sectors
    fat = bytearray(disk[fat_start:fat_start + fat_sectors * sector])
    entry_offset = root_start + 32
    next_cluster = 2

    def fat12(cluster, value):
        pos = cluster + cluster // 2
        word = fat[pos] | (fat[pos + 1] << 8)
        word = ((word & 0x000F) | (value << 4)) if cluster & 1 else ((word & 0xF000) | value)
        fat[pos:pos + 2] = struct.pack("<H", word)

    for name, short, content in files:
        count = max(1, (len(content) + cluster_size - 1) // cluster_size)
        first = next_cluster
        for i in range(count):
            cluster = next_cluster + i
            fat12(cluster, cluster + 1 if i + 1 < count else 0xfff)
            start = data_start + (cluster - 2) * cluster_size
            disk[start:start + len(content[i * cluster_size:(i + 1) * cluster_size])] = content[i * cluster_size:(i + 1) * cluster_size]
        next_cluster += count
        checksum = 0
        for b in short:
            checksum = (((checksum & 1) << 7) + (checksum >> 1) + b) & 255
        units = list(name.encode("utf-16le"))
        chars = [units[i:i + 2] for i in range(0, len(units), 2)] + [[0, 0]]
        chars += [[255, 255]] * (13 - len(chars))
        lfn = bytearray(32)
        lfn[0], lfn[11], lfn[13] = 0x41, 0x0f, checksum
        for position, char in zip([1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30], chars):
            lfn[position:position + 2] = bytes(char)
        disk[entry_offset:entry_offset + 32] = lfn
        entry_offset += 32
        entry = bytearray(32)
        entry[:11], entry[11] = short, 0x20
        struct.pack_into("<H", entry, 26, first)
        struct.pack_into("<I", entry, 28, len(content))
        disk[entry_offset:entry_offset + 32] = entry
        entry_offset += 32
    for i in range(fat_count):
        start = fat_start + i * fat_sectors * sector
        disk[start:start + len(fat)] = fat
    f.seek(0)
    f.write(disk)
