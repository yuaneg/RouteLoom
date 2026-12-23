#!/bin/sh
set -eu
name=local.yuaneg.routeloom.network
if /bin/launchctl print "system/$name" >/dev/null 2>&1; then
    /bin/launchctl bootout "system/$name"
fi
if /bin/launchctl print "system/$name" >/dev/null 2>&1; then
    echo "网络助手仍在运行，已停止删除。" >&2
    exit 1
fi
/bin/rm -f "/Library/LaunchDaemons/$name.plist" "/Library/PrivilegedHelperTools/$name" \
    /var/run/local.yuaneg.routeloom.sock \
    /Library/PrivilegedHelperTools/local.yuaneg.routeloom.users
