#!/bin/bash
set -euo pipefail
bin="$1/Contents/MacOS"
config="$(dirname "$0")/../packaging/app_name.py"
name=$(python3 "$config")
ui=$(python3 "$config" uiExecutableName)
client=$(python3 "$config" executableName)
helper=$(python3 "$config" helperName)
info="$1/Contents/Info.plist"
test "$(plutil -extract CFBundleExecutable raw "$info")" = "$ui"
test "$(plutil -extract ClientExecutable raw "$info")" = "$client"
test "$(plutil -extract ProfileDirectory raw "$info")" = "$(python3 "$config" dataFolder)"
test "$(plutil -extract NetworkHelperLabel raw "$info")" = "$helper"
test "$(basename "$1")" = "$name.app"
for key in CFBundleName CFBundleDisplayName; do
  test "$(plutil -extract "$key" raw "$1/Contents/Info.plist")" = "$name"
done
for exe in "$bin/$ui" "$bin/$client" "$bin/openvpn"; do
  test -x "$exe"

  for cpu in arm64 x86_64; do
    lipo "$exe" -verify_arch "$cpu"
    otool -arch "$cpu" -l "$exe" | awk '$1=="minos" {found=1; if ($2+0>14) exit 1} END {if(!found)exit 1}'
    otool -arch "$cpu" -L "$exe" | awk 'NR>1 && $1 !~ /^\/(usr\/lib|System\/Library)\// {print "Unexpected dependency:",$1; exit 1}'
  done
done
engine="$bin/openvpn"
env -i PATH=/usr/bin:/bin:/sbin:/usr/sbin "$engine" --version
env -i PATH=/usr/bin:/bin:/sbin:/usr/sbin "$engine" --show-ciphers | grep 'AES-256-GCM'
env -i PATH=/usr/bin:/bin:/sbin:/usr/sbin "$engine" --genkey secret /dev/stdout | grep -c '^-----BEGIN OpenVPN Static key'
id=$(plutil -extract CFBundleIdentifier raw "$1/Contents/Info.plist")
test "$id" = "$(python3 "$config" bundleId)"
test "$(plutil -extract Label raw "$1/Contents/Resources/network.plist")" = "$helper"
test "$(plutil -extract ProgramArguments.0 raw "$1/Contents/Resources/network.plist")" = "/Library/PrivilegedHelperTools/$helper"
grep -Fq "../MacOS/$client" "$1/Contents/Resources/install.sh"
for file in "$1"/Contents/Resources/{install,uninstall}.sh "$bin/$client"; do
  LC_ALL=C grep -aFq "$id.users" "$file"
  grep -aFq "$helper" "$file"
done
# Catch an old 2.0.10/11 engine accidentally reused from the build cache.
if LC_ALL=C grep -aFq 'RouteLoom: IP_BOUND_IF' "$engine" || LC_ALL=C grep -aFq -- '--bind-dev' "$bin/$client"; then
  echo "Unexpected interface binding in the packaged transport" >&2
  exit 1
fi
