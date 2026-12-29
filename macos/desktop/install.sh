#!/bin/sh
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 022
case "${1:-}" in ''|*[!0-9]*) exit 1;; esac
[ "$1" -ge 500 ] && [ "$1" -lt 4294967295 ] || exit 1
cd "$(dirname "$0")"
name=@helperName@
case "$name" in *@*) echo "请使用构建后的脚本" >&2; exit 1;; esac
tool=/Library/PrivilegedHelperTools/$name
plist=/Library/LaunchDaemons/$name.plist
plutil -lint network.plist
codesign --verify --strict ../MacOS/@executableName@
install -o root -g wheel -m 755 ../MacOS/@executableName@ "$tool.new"
install -o root -g wheel -m 644 network.plist "$plist.new"
launchctl bootout "system/$name" 2>/dev/null || true
mv -f "$tool.new" "$tool"
mv -f "$plist.new" "$plist"
users=/Library/PrivilegedHelperTools/@bundleId@.users
touch "$users"
chown root:wheel "$users"
chmod 644 "$users"
grep -Fqx "$1" "$users" || printf '%s\n' "$1" >> "$users"
launchctl bootstrap system "$plist"
