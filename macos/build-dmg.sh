#!/bin/bash
set -euo pipefail
root="$(cd "$(dirname "$0")" && pwd)"
name=$(python3 "$root/packaging/app_name.py")
app="$PWD/$name.app"
[[ $(plutil -extract CFBundleDisplayName raw "$app/Contents/Info.plist") == "$name" ]]
out="$PWD/RouteLoom-macOS-universal.dmg"
codesign --verify --strict --deep "$app"
bash "$root/tests/bundle-test.sh" "$app"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 -m venv "$tmp/env"
"$tmp/env/bin/python" -m pip install --disable-pip-version-check dmgbuild==1.6.5
(
  cd "$tmp"
  swift "$root/packaging/background.swift" "$name"
  "$tmp/env/bin/dmgbuild" -s "$root/packaging/dmg.py" -Dapp="$app" "$name" "$out"
)
hdiutil verify "$out"
shasum -a 256 RouteLoom-macOS-universal.dmg > dmg-SHA256SUMS.txt
