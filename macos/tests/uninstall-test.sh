#!/bin/bash
set -eu
base=$(mktemp -d "${TMPDIR:-/tmp}/rl-test.XXXXXX")
trap 'rm -rf "$base"' EXIT
cd "$(dirname "$0")/.."
name=$(python3 packaging/app_name.py bundleId)
helper=$(python3 packaging/app_name.py helperName)
mkdir "$base/Resources"
python3 packaging/app_name.py --render "$base"
mkdir -p "$base/Library/LaunchDaemons" "$base/Library/PrivilegedHelperTools" "$base/var/run"
sed -e "s|/Library/|$base/Library/|g" -e "s|/var/run/|$base/var/run/|g" \
    -e "s|/bin/launchctl|$base/launchctl|g" "$base/Resources/uninstall.sh" >"$base/test.sh"
cd "$base"
cat >launchctl <<'INNER'
#!/bin/sh
case "$1" in
    print) test -f running ;;
    bootout) test ! -f fail && rm running ;;
esac
INNER
chmod +x launchctl
touch running fail
touch "Library/LaunchDaemons/$helper.plist" Library/PrivilegedHelperTools/{$name.users,$helper} "var/run/$name.sock" Library/keep
if sh test.sh;then exit 1;fi
test "$(find Library var -type f | wc -l)" -eq 5
rm fail
sh test.sh
sh test.sh
test ! -f running
test -f Library/keep
test "$(find Library var -type f | wc -l)" -eq 1
echo "Failed stop preserves records, successful removal and repeat cleanup PASS"
