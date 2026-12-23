#!/bin/zsh
set -e
cd "${0:A:h}"
echo "将移除本机所有用户共用的 RouteLoom 网络助手及授权记录，保留线路和凭据。"
read "answer?输入 REMOVE 继续："
[[ "$answer" == REMOVE ]] || exit 0
sudo /bin/sh desktop/uninstall.sh
