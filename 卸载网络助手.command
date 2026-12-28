#!/bin/zsh
set -e
cd "${0:A:h}"
name=$(python3 packaging/app_name.py)
helper=$(python3 packaging/app_name.py helperName)
echo "将移除本机所有用户共用的 $name ($helper) 网络助手及授权记录，保留线路和凭据。"
read "answer?输入 REMOVE 继续："
[[ "$answer" == REMOVE ]] || exit 0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/Resources"
python3 packaging/app_name.py --render "$tmp"
sudo /bin/sh "$tmp/Resources/uninstall.sh"
