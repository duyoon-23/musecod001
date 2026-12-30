#!/bin/sh
cd "$(dirname "$0")" || exit 1
PORT="${PORT:-8788}"
export PORT
echo "올라운드런을 시작합니다: http://127.0.0.1:$PORT"
(sleep 1
  if command -v open >/dev/null 2>&1; then open "http://127.0.0.1:$PORT"
  elif command -v xdg-open >/dev/null 2>&1; then xdg-open "http://127.0.0.1:$PORT"
  fi) >/dev/null 2>&1 &
NODE_OPTIONS=--openssl-legacy-provider exec node server.mjs
