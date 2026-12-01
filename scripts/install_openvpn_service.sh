#!/bin/sh
set -eu

echo "install_openvpn_service.sh 已合并到统一服务安装器。"
exec "$(CDPATH= cd -- "$(dirname "$0")" && pwd)/install_service.sh" "$@"
