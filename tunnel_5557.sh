#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PORT=5557
OUT=public_url_5557.txt
rm -f "$OUT"
if ! command -v cloudflared >/dev/null 2>&1; then
  echo "cloudflared not found on PATH"
  exit 1
fi
echo "* Tunneling http://127.0.0.1:$PORT ..."
cloudflared tunnel --url "http://127.0.0.1:$PORT" --no-autoupdate 2>&1 | while IFS= read -r line; do
  echo "$line"
  if echo "$line" | grep -qoE 'https://[a-zA-Z0-9-]+\.trycloudflare\.com'; then
    url=$(echo "$line" | grep -oE 'https://[a-zA-Z0-9-]+\.trycloudflare\.com' | head -1)
    echo "$url" > "$OUT"
    echo ""
    echo " PUBLIC URL: $url"
    echo " saved to: $(pwd)/$OUT"
  fi
done
