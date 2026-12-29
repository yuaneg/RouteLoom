#!/bin/zsh
set -e
cd "${0:A:h}"
name=$(python3 packaging/app_name.py)
id=$(python3 packaging/app_name.py bundleId)
client=$(python3 packaging/app_name.py executableName)
ui=$(python3 packaging/app_name.py uiExecutableName)
export MACOSX_DEPLOYMENT_TARGET=13.0
if [[ ! -f target/engine/openvpn || build-engine.sh -nt target/engine/openvpn ]] || ! lipo target/engine/openvpn -verify_arch arm64 || ! lipo target/engine/openvpn -verify_arch x86_64; then
  ./build-engine.sh
fi
RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HOME=/build" cargo build --release --locked --target aarch64-apple-darwin --target x86_64-apple-darwin
bundle="$PWD/$name.app"
app="$bundle/Contents"
[[ ! -L "$bundle" ]] || exit 1
if [[ -e "$bundle" ]]; then
  [[ $(plutil -extract CFBundleIdentifier raw "$app/Info.plist") == "$id" ]] || { echo "目标应用已存在，拒绝覆盖" >&2; exit 1; }
fi
# Stage from scratch so changing executable names leaves no old binaries.
stage=$(mktemp -d "$PWD/target/app.XXXXXX")
output="$bundle"
bundle="$stage/$name.app"
app="$bundle/Contents"
mkdir -p "$app/MacOS" "$app/Resources" target/App.iconset
swift macos/desktop/Icon.swift
iconutil -c icns target/App.iconset -o "$app/Resources/App.icns"
python3 packaging/app_name.py --render "$app"
if [[ -n "${RELEASE_VERSION:-}" ]]; then
  plutil -replace CFBundleShortVersionString -string "$RELEASE_VERSION" "$app/Info.plist"
  plutil -replace CFBundleVersion -string "$RELEASE_VERSION" "$app/Info.plist"
fi
rm -f "$app/MacOS/$client"
lipo -create target/{aarch64,x86_64}-apple-darwin/release/routeloom -output "$app/MacOS/$client"
install -m 755 target/engine/openvpn "$app/MacOS/openvpn"
mkdir -p "$app/Resources/Licenses"
cp target/engine/licenses/* "$app/Resources/Licenses/"
cp LICENSE "$app/Resources/Licenses/RouteLoom.txt"
for cpu in arm64 x86_64; do
  swiftc -target "${cpu}-apple-macos13.0" -parse-as-library -O macos/desktop/App.swift macos/desktop/NetworkStatus.swift macos/desktop/Updates.swift macos/desktop/Profiles.swift macos/desktop/Importer.swift macos/desktop/Cleanup.swift macos/desktop/Editor.swift macos/desktop/Settings.swift -o "$stage/ui-$cpu"
done
lipo -create "$stage"/ui-{arm64,x86_64} -output "$app/MacOS/$ui"
codesign --force --deep --sign - "$bundle"
codesign --verify --deep --strict "$bundle"
bash tests/bundle-test.sh "$bundle"
if [[ -e "$output" ]]; then
  mv "$output" "$stage/previous"
  mv "$bundle" "$output" || { mv "$stage/previous" "$output"; exit 1; }
  rm -rf "$stage/previous"
else
  mv "$bundle" "$output"
fi
rm -f "$stage"/ui-{arm64,x86_64}
rmdir "$stage"
