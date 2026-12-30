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
if [ ! -d /Library/PrivilegedHelperTools ]; then
    install -d -o root -g wheel -m 755 /Library/PrivilegedHelperTools
fi
install -o root -g wheel -m 755 ../MacOS/@executableName@ "$tool.new"
install -o root -g wheel -m 644 network.plist "$plist.new"
if launchctl print "system/$name" >/dev/null 2>&1; then
    launchctl bootout "system/$name"
    tries=0
    while launchctl print "system/$name" >/dev/null 2>&1; do
        tries=$((tries + 1))
        [ "$tries" -lt 50 ] || exit 1
        sleep 0.1
    done
fi
mv -f "$tool.new" "$tool"
mv -f "$plist.new" "$plist"
launchctl bootstrap system "$plist"
launchctl kickstart "system/$name"
users=/Library/PrivilegedHelperTools/@bundleId@.users
touch "$users"
chown root:wheel "$users"
chmod 644 "$users"
grep -Fqx "$1" "$users" || printf '%s\n' "$1" >> "$users"
