#!/bin/sh
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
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
rules=/Library/PrivilegedHelperTools/local.yuaneg.dualvpn.routes
touch "$rules"
chown root:wheel "$rules"
chmod 644 "$rules"
printf '%s\n' "$1" | while IFS= read -r key; do
    grep -Fqx "$key" "$rules" || printf '%s\n' "$key" >> "$rules"
done
launchctl bootstrap system "$plist"
