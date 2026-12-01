#!/bin/sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
DIST="${1:-$ROOT/dist}"
NAME="adgate-open-source"
STAGE="$DIST/$NAME"
ARCHIVE="$DIST/$NAME.tar.gz"

rm -rf "$STAGE" "$ARCHIVE"
mkdir -p "$STAGE"

cd "$ROOT"
tar -cf - \
  --exclude='__pycache__' --exclude='*.pyc' \
  .gitignore LICENSE README.md Dockerfile Makefile docker-compose.yml \
  pyproject.toml requirements.txt requirements-dev.txt \
  adgate client deploy scripts tests \
  | tar -xf - -C "$STAGE"

if rg -n -i \
  '(BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|auth\.token[[:space:]]*=[[:space:]]*"[0-9a-f]{16,}")' \
  "$STAGE" >/dev/null 2>&1; then
  echo "发布包敏感信息扫描未通过，请人工检查 $STAGE" >&2
  exit 1
fi

if find "$STAGE" -type f \( \
  -name '*.db' -o -name '*.key' -o -name '*.log' -o \
  -name 'frpc.toml' -o -name 'initial_admin_password.txt' \
\) | grep -q .; then
  echo "发布包包含运行数据或密钥，请人工检查 $STAGE" >&2
  exit 1
fi

tar -czf "$ARCHIVE" -C "$DIST" "$NAME"
echo "已生成：$STAGE"
echo "已生成：$ARCHIVE"
