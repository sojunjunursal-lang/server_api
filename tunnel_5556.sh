#!/usr/bin/env bash
# Run Cloudflare tunnel alone for port 5556 — prints URL and writes public_url.txt
set -euo pipefail
cd "$(dirname "$0")"
PORT=5556
OUT=public_url.txt
rm -f "$OUT"
if ! command -v cloudflared >/dev/null 2>&1; then
  echo "cloudflared not found. Install:"
  echo "  curl -L https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64 -o cloudflared"
  echo "  chmod +x cloudflared && sudo mv cloudflared /usr/local/bin/"
  exit 1
fi
echo "* Tunneling http://127.0.0.1:$PORT ..."
# parse URL from cloudflared log while running
cloudflared tunnel --url "http://127.0.0.1:$PORT" --no-autoupdate 2>&1 | while IFS= read -r line; do
  echo "$line"
  if echo "$line" | grep -qoE 'https://[a-zA-Z0-9-]+\.trycloudflare\.com'; then
    url=$(echo "$line" | grep -oE 'https://[a-zA-Z0-9-]+\.trycloudflare\.com' | head -1)
    echo "$url" > "$OUT"
    echo ""
    echo "========================================"
    echo " PUBLIC URL: $url"
    echo " saved to: $(pwd)/$OUT"
    echo "========================================"
  fi
done
