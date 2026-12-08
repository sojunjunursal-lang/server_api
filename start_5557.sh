#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

fuser -k 5557/tcp 2>/dev/null || true
pkill -f "gunicorn.*5557" 2>/dev/null || true
sleep 1

export GUNICORN=1
export WAF_POOL_SIZE="${WAF_POOL_SIZE:-2}"
export WAF_WARM_PAGES="${WAF_WARM_PAGES:-2}"
export WEB_CONCURRENCY="${WEB_CONCURRENCY:-5}"
export GUNICORN_THREADS="${GUNICORN_THREADS:-4}"
export GUNICORN_TIMEOUT="${GUNICORN_TIMEOUT:-180}"
export START_TUNNEL="${START_TUNNEL:-1}"

python3 -m pip install -q gunicorn 2>/dev/null || true

echo "* starting gunicorn :5557 workers=$WEB_CONCURRENCY"
echo "* Cloudflare URL: run ./tunnel_5557.sh in another terminal"
echo "* or wait for PUBLIC URL line / cat public_url_5557.txt"
echo "* or curl -s http://127.0.0.1:5557/public_url"

if [ "$START_TUNNEL" = "1" ]; then
  # start tunnel in background and capture URL
  if command -v cloudflared >/dev/null 2>&1; then
    (
      cloudflared tunnel --url "http://127.0.0.1:5557" --no-autoupdate 2>&1 | while IFS= read -r line; do
        echo "$line"
        u=$(echo "$line" | grep -oE 'https://[a-zA-Z0-9-]+\.trycloudflare\.com' | head -1 || true)
        if [ -n "$u" ]; then
          echo "$u" > "public_url_5557.txt"
          echo "* PUBLIC URL SAVED: $u"
        fi
      done
    ) &
    echo "* cloudflared background pid $!"
  else
    echo "* cloudflared not installed — tunnel skipped"
  fi
fi

MOD="hostserver:app"
[ "5557" = "5557" ] && MOD="server5557:app"
CFG="gunicorn_5557.py"
exec gunicorn -c "$CFG" "$MOD"
