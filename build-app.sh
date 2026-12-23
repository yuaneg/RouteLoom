#!/bin/zsh
set -e
cd "${0:A:h}"
export MACOSX_DEPLOYMENT_TARGET=14.0
if [[ ! -f target/engine/openvpn || build-engine.sh -nt target/engine/openvpn ]]; then
  ./build-engine.sh
fi
RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HOME=/build" cargo build --release --locked
app=RouteLoom.app/Contents
mkdir -p "$app/MacOS" "$app/Resources" target/App.iconset
swift desktop/Icon.swift
iconutil -c icns target/App.iconset -o "$app/Resources/App.icns"
cp desktop/network.plist desktop/install.sh desktop/uninstall.sh "$app/Resources/"
cp desktop/Info.plist "$app/"
if [[ -n "${RELEASE_VERSION:-}" ]]; then
  plutil -replace CFBundleShortVersionString -string "$RELEASE_VERSION" "$app/Info.plist"
  plutil -replace CFBundleVersion -string "$RELEASE_VERSION" "$app/Info.plist"
fi
rm -f "$app/MacOS/routeloom"
cp -c target/release/routeloom "$app/MacOS/"
install -m 755 target/engine/openvpn "$app/MacOS/openvpn"
mkdir -p "$app/Resources/Licenses"
cp target/engine/licenses/* "$app/Resources/Licenses/"
swiftc -target arm64-apple-macos14.0 -parse-as-library -O desktop/App.swift desktop/Updates.swift desktop/Profiles.swift desktop/Importer.swift desktop/Cleanup.swift desktop/Editor.swift desktop/Settings.swift -o "$app/MacOS/RouteLoomUI"
codesign --force --deep --sign - RouteLoom.app
codesign --verify --deep --strict RouteLoom.app
bash tests/bundle-test.sh RouteLoom.app
