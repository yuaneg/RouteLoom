#!/bin/zsh
set -e
cd "${0:A:h}"
name=$(python3 packaging/app_name.py)
export MACOSX_DEPLOYMENT_TARGET=14.0
if [[ ! -f target/engine/openvpn || build-engine.sh -nt target/engine/openvpn ]] || ! lipo target/engine/openvpn -verify_arch arm64 || ! lipo target/engine/openvpn -verify_arch x86_64; then
  ./build-engine.sh
fi
RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HOME=/build" cargo build --release --locked --target aarch64-apple-darwin --target x86_64-apple-darwin
bundle="$PWD/$name.app"
app="$bundle/Contents"
[[ ! -L "$bundle" ]] || exit 1
if [[ -e "$bundle" ]]; then
  [[ $(plutil -extract CFBundleIdentifier raw "$app/Info.plist") == org.routeloom.app ]] || { echo "目标应用已存在，拒绝覆盖" >&2; exit 1; }
fi
mkdir -p "$app/MacOS" "$app/Resources" target/App.iconset
swift desktop/Icon.swift
iconutil -c icns target/App.iconset -o "$app/Resources/App.icns"
cp desktop/network.plist desktop/install.sh desktop/uninstall.sh "$app/Resources/"
cp desktop/Info.plist "$app/"
plutil -insert CFBundleName -string "$name" "$app/Info.plist"
plutil -insert CFBundleDisplayName -string "$name" "$app/Info.plist"
if [[ -n "${RELEASE_VERSION:-}" ]]; then
  plutil -replace CFBundleShortVersionString -string "$RELEASE_VERSION" "$app/Info.plist"
  plutil -replace CFBundleVersion -string "$RELEASE_VERSION" "$app/Info.plist"
fi
rm -f "$app/MacOS/routeloom"
lipo -create target/{aarch64,x86_64}-apple-darwin/release/routeloom -output "$app/MacOS/routeloom"
install -m 755 target/engine/openvpn "$app/MacOS/openvpn"
mkdir -p "$app/Resources/Licenses"
cp target/engine/licenses/* "$app/Resources/Licenses/"
cp LICENSE "$app/Resources/Licenses/RouteLoom.txt"
for cpu in arm64 x86_64; do
  swiftc -target "${cpu}-apple-macos14.0" -parse-as-library -O desktop/App.swift desktop/NetworkStatus.swift desktop/Updates.swift desktop/Profiles.swift desktop/Importer.swift desktop/Cleanup.swift desktop/Editor.swift desktop/Settings.swift -o "target/RouteLoomUI-$cpu"
done
lipo -create target/RouteLoomUI-{arm64,x86_64} -output "$app/MacOS/RouteLoomUI"
codesign --force --deep --sign - "$bundle"
codesign --verify --deep --strict "$bundle"
bash tests/bundle-test.sh "$bundle"
