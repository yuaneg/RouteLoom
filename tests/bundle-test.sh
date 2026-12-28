#!/bin/bash
set -euo pipefail
bin="$1/Contents/MacOS"
name=$(python3 "$(dirname "$0")/../packaging/app_name.py")
test "$(basename "$1")" = "$name.app"
for key in CFBundleName CFBundleDisplayName; do
  test "$(plutil -extract "$key" raw "$1/Contents/Info.plist")" = "$name"
done
for exe in "$bin"/{RouteLoomUI,routeloom,openvpn}; do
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
test "$id" = org.routeloom.app
test "$(plutil -extract Label raw "$1/Contents/Resources/network.plist")" = "$id.network"
for file in "$1"/Contents/Resources/{install,uninstall}.sh "$bin"/{RouteLoomUI,routeloom}; do
  grep -aFq "$id.network" "$file"
done
# Catch an old 2.0.10/11 engine accidentally reused from the build cache.
if LC_ALL=C grep -aFq 'RouteLoom: IP_BOUND_IF' "$engine" || LC_ALL=C grep -aFq -- '--bind-dev' "$bin/routeloom"; then
  echo "Unexpected interface binding in the packaged transport" >&2
  exit 1
fi
