#!/bin/bash
set -euo pipefail
root="$(cd "$(dirname "$0")" && pwd)"
app="$PWD/RouteLoom.app"
out="$PWD/RouteLoom-macOS-arm64.dmg"
codesign --verify --strict --deep "$app"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 -m venv "$tmp/env"
"$tmp/env/bin/python" -m pip install --disable-pip-version-check dmgbuild==1.6.5
(
  cd "$tmp"
  swift "$root/packaging/background.swift"
  "$tmp/env/bin/dmgbuild" -s "$root/packaging/dmg.py" -Dapp="$app" RouteLoom "$out"
)
hdiutil verify "$out"
shasum -a 256 RouteLoom-macOS-arm64.dmg > dmg-SHA256SUMS.txt
