#!/bin/sh
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 022
case "${1:-}" in ''|*[!0-9]*) exit 1;; esac
[ "$1" -ge 500 ] && [ "$1" -lt 4294967295 ] || exit 1
cd "$(dirname "$0")"
name=local.yuaneg.dualvpn.network
tool=/Library/PrivilegedHelperTools/$name
plist=/Library/LaunchDaemons/$name.plist
plutil -lint network.plist
codesign --verify --strict ../MacOS/dualvpn
install -o root -g wheel -m 755 ../MacOS/dualvpn "$tool.new"
install -o root -g wheel -m 644 network.plist "$plist.new"
launchctl bootout "system/$name" 2>/dev/null || true
mv -f "$tool.new" "$tool"
mv -f "$plist.new" "$plist"
users=/Library/PrivilegedHelperTools/local.yuaneg.dualvpn.users
touch "$users"
chown root:wheel "$users"
chmod 644 "$users"
grep -Fqx "$1" "$users" || printf '%s\n' "$1" >> "$users"
# Preserve legacy public host grants. No new public grants are added here.
launchctl bootstrap system "$plist"
