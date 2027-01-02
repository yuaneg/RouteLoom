#!/bin/bash
# Exercise the rendered installer without root, a real daemon or system files.
set -euo pipefail
cd "$(dirname "$0")/.."
base=$(mktemp -d "${TMPDIR:-/tmp}/rl-install.XXXXXX")
trap 'rm -rf "$base"' EXIT
mkdir -p "$base"/{Resources,MacOS,Library/LaunchDaemons,bin}
python3 packaging/app_name.py --render "$base"
client=$(python3 packaging/app_name.py executableName)
bundle=$(python3 packaging/app_name.py bundleId)
helper=$(python3 packaging/app_name.py helperName)
touch "$base/MacOS/$client"
for file in "$base/MacOS/$client" "$base/Resources/network.plist"; do
    xattr -w com.apple.quarantine '0181;60000000;Chrome;' "$file"
done
sed -e "s|/Library/|$base/Library/|g" -e "s|^PATH=|PATH=$base/bin:|" "$base/Resources/install.sh" > "$base/Resources/test.sh"
cd "$base"
cat > bin/launchctl <<'SH'
#!/bin/sh
case "$1" in
    print) test -f running ;;
    bootout) test ! -f blocked && rm running ;;
    bootstrap) test ! -f fail && touch running ;;
    kickstart) test -f running && touch started ;;
    *) exit 1 ;;
esac
SH
cat > bin/install <<'SH'
#!/bin/sh
if [ "$1" = -d ]; then mkdir -p "$8"; else cp "$7" "$8"; fi
SH
for cmd in codesign chown; do printf '#!/bin/sh\nexit 0\n' > "bin/$cmd"; done
chmod +x bin/*
users="Library/PrivilegedHelperTools/$bundle.users"
touch Resources/fail
if sh Resources/test.sh 501; then exit 1; fi
test ! -e "$users"
rm Resources/fail
sh Resources/test.sh 501
test -f Resources/started
for file in "Library/PrivilegedHelperTools/$helper" "Library/LaunchDaemons/$helper.plist"; do
    test -f "$file"
    if xattr -p com.apple.quarantine "$file" 2>/dev/null; then exit 1; fi
done
for file in "MacOS/$client" Resources/network.plist; do
    xattr -p com.apple.quarantine "$file" >/dev/null
done
touch Resources/blocked
if sh Resources/test.sh 502; then exit 1; fi
test "$(cat "$users")" = 501
rm Resources/blocked Resources/started
sh Resources/test.sh 502
sh Resources/test.sh 501
test -f Resources/started
test "$(cat "$users")" = "$(printf '501\n502')"
