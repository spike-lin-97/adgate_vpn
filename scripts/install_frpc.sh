#!/bin/sh
# 下载官方 frp 发行包中的 frpc，安装到项目 bin/frpc。
set -eu

VER="${FRP_VERSION:-0.72.0}"
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64) GOARCH=amd64 ;;
  aarch64|arm64) GOARCH=arm64 ;;
  *) echo "暂不支持的架构: $ARCH" >&2; exit 1 ;;
esac

NAME="frp_${VER}_linux_${GOARCH}"
BASE="https://github.com/fatedier/frp/releases/download/v${VER}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

curl -fsSL -o "$TMP/$NAME.tar.gz" "$BASE/$NAME.tar.gz"
curl -fsSL -o "$TMP/frp_sha256_checksums.txt" "$BASE/frp_sha256_checksums.txt"
(
  cd "$TMP"
  grep "$NAME.tar.gz" frp_sha256_checksums.txt | sha256sum -c -
  tar -xzf "$NAME.tar.gz"
)
mkdir -p "$ROOT/bin"
install -m 0755 "$TMP/$NAME/frpc" "$ROOT/bin/frpc"
echo "已安装 $ROOT/bin/frpc"
echo "在 Docker 后台填写 /opt/adgate/bin/frpc，宿主机部署填写 $ROOT/bin/frpc"
