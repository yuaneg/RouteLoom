#!/bin/zsh
set -e
name=local.yuaneg.dualvpn.network
sudo /bin/launchctl bootout "system/$name" || true
sudo /bin/rm -f "/Library/LaunchDaemons/$name.plist" "/Library/PrivilegedHelperTools/$name" /var/run/local.yuaneg.dualvpn.sock /Library/PrivilegedHelperTools/local.yuaneg.dualvpn.routes /Library/PrivilegedHelperTools/local.yuaneg.dualvpn.users
