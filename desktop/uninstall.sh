#!/bin/sh
set -eu
name=org.routeloom.app.network
if /bin/launchctl print "system/$name" >/dev/null 2>&1; then
    /bin/launchctl bootout "system/$name"
fi
if /bin/launchctl print "system/$name" >/dev/null 2>&1; then
    echo "网络助手仍在运行，已停止删除。" >&2
    exit 1
fi
tool="/Library/PrivilegedHelperTools/$name"
if [ -x "$tool" ] && /usr/bin/grep -aq -- '--clear-proxy-leases' "$tool"; then
    "$tool" --clear-proxy-leases
fi
/bin/rm -f "/Library/LaunchDaemons/$name.plist" "/Library/PrivilegedHelperTools/$name" \
    /var/run/org.routeloom.app.sock \
    /Library/PrivilegedHelperTools/org.routeloom.app.users
