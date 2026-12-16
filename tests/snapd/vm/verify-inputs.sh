#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export LC_ALL=C
unset DISPLAY WAYLAND_DISPLAY DBUS_SESSION_BUS_ADDRESS GPG_TTY PINENTRY_USER_DATA

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
image=Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2
checksum=Fedora-Cloud-45-1.4-x86_64-CHECKSUM
key=fedora.gpg
manifest=rpm-manifest.sha256

expected_fingerprint=4F50A6114CD5C6976A7F1179655A4B02F577861E
expected_sha256=50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0
expected_bytes=606732288
expected_manifest=44345441a894ff23c322ba8ed61f81c4e2171d6f9ee892cdb3f6ec9dbcdd9894
expected_count=178

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  exit 1
}

check_pin() {
  local result
  result=$(sha256sum "$1") || return 1
  [[ $result == "$2  $1" ]]
}

for file in "$image" "$checksum" "$key" "$manifest"; do
  [[ -f $file && ! -L $file && -s $file ]] || fail "invalid input: $file"
done
[[ -d rpms-fedora && ! -L rpms-fedora ]] || fail 'RPM set'

work=$(mktemp -d -- "${TMPDIR:-/tmp}/verify-snapd.XXXXXXXX")
trap 'rm -r -- "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
export HOME="$work/home" GNUPGHOME="$work/gnupg" TMPDIR="$work"
mkdir "$HOME" "$GNUPGHOME" "$work/rpmdb" "$work/locks"

gpg_args=(--no-options --batch --yes --no-tty --pinentry-mode loopback --passphrase ''
  --no-autostart --disable-dirmngr --no-auto-key-retrieve)
gpg "${gpg_args[@]}" --import "$key" >/dev/null 2>&1 || fail 'Fedora key import'
gpg "${gpg_args[@]}" --status-fd 1 --output "$work/signed" --verify "$checksum" \
  >"$work/status" 2>/dev/null || fail 'CHECKSUM signature'
awk -v fpr="$expected_fingerprint" '
  $1 != "[GNUPG:]" { exit 1 }
  $2 == "PLAINTEXT" { plain++; next }
  $2 == "NEWSIG" { signatures++; next }
  $2 == "VALIDSIG" {
    if (NF != 12 || $3 != fpr || $12 != fpr) exit 1
    valid++; next
  }
  $2 !~ /^(KEY_CONSIDERED|SIG_ID|GOODSIG|TRUST_UNDEFINED)$/ { exit 1 }
  END { if (plain != 1 || signatures != 1 || valid != 1) exit 1 }
' "$work/status" || fail 'CHECKSUM signature'

awk -v name="$image" -v bytes="$expected_bytes" -v sha="$expected_sha256" '
  index($0, name) { mentions++ }
  $0 == "# " name ": " bytes " bytes" { size_line = NR }
  $0 == "SHA256 (" name ") = " sha { hash_line = NR }
  END { exit !(mentions == 2 && size_line && hash_line == size_line + 1) }
' "$work/signed" || fail 'signed image entry'
size=$(stat -c '%s' "$image") || fail 'image size/hash'
[[ $size == "$expected_bytes" ]] && check_pin "$image" "$expected_sha256" || fail 'image size/hash'

check_pin "$manifest" "$expected_manifest" || fail 'manifest pin'
shopt -s dotglob nullglob
rpms=(rpms-fedora/*)
(( ${#rpms[@]} == expected_count )) || fail 'RPM set'
for file in "${rpms[@]}"; do
  [[ $file == *.rpm && -f $file && ! -L $file && -s $file ]] || fail 'RPM set'
done
sort "$manifest" >"$work/expected"
sha256sum "${rpms[@]}" | sort >"$work/actual" || fail 'RPM set'
cmp -s "$work/expected" "$work/actual" || fail 'RPM set'
awk 'seen[$1]++ { exit 1 }' "$work/actual" || fail 'RPM set'

gpg "${gpg_args[@]}" --armor --export "${expected_fingerprint}!" \
  >"$work/fedora45.asc" 2>/dev/null || fail 'RPM key export'
[[ -s $work/fedora45.asc ]] || fail 'RPM key export'
rpm_args=(--noplugins --dbpath "$work/rpmdb" --define '_keyring rpmdb'
  --define "_rpmlock_path $work/locks/rpm.lock"
  --define "_keyring_lockpath $work/locks/keyring.lock")
rpm "${rpm_args[@]}" --import "$work/fedora45.asc" || fail 'RPM key import'

for file in "${rpms[@]}"; do
  printf '%s:\n' "$file"
  printf '    Header OpenPGP V4 RSA/SHA256 signature, key fingerprint: %s: OK\n' "${expected_fingerprint,,}"
  printf '    Header SHA256 digest: OK\n    Payload SHA256 digest: OK\n'
done >"$work/required"
rpmkeys "${rpm_args[@]}" --checksig --verbose "${rpms[@]}" \
  >"$work/evidence" 2>&1 || fail 'RPM evidence'
cmp -s "$work/required" "$work/evidence" || fail 'RPM evidence'

rpm "${rpm_args[@]}" -qp --qf '%{NAME} %{EPOCHNUM} %{VERSION} %{RELEASE} %{ARCH}\n' \
  "${rpms[@]}" >"$work/metadata" || fail 'target NEVRAs'
awk -v count="$expected_count" '
  BEGIN {
    want["snapd"] = "snapd 0 2.77.1 0.fc45 x86_64"
    want["snap-confine"] = "snap-confine 0 2.77.1 0.fc45 x86_64"
    want["snapd-selinux"] = "snapd-selinux 0 2.77.1 0.fc45 noarch"
  }
  NF != 5 || seen[$0]++ { exit 1 }
  $1 in want {
    if ($0 != want[$1] || found[$1]++) exit 1
    printf "NEVRA: %s-%s:%s-%s.%s\n", $1, $2, $3, $4, $5
  }
  END {
    if (NR != count) exit 1
    for (name in want) if (!found[name]) exit 1
  }
' "$work/metadata" >"$work/targets" || fail 'target NEVRAs'

printf 'CHECKSUM signer: %s\n' "$expected_fingerprint"
printf '%s: %s bytes, SHA256 %s\n' "$image" "$size" "$expected_sha256"
printf '%s: SHA256 %s\n' "$manifest" "$expected_manifest"
printf 'RPM count: %s (each with OpenPGP, header SHA256 and payload SHA256 OK)\n' "${#rpms[@]}"
cat "$work/targets"
printf 'PASS: signed Fedora checksum, image size/hash, exact RPM set, signatures and target NEVRAs\n'
