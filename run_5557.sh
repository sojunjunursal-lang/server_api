#!/usr/bin/env bash
# run_5557.sh — starts Cloudflare tunnel, prints URL, then starts Gunicorn
set -euo pipefail
cd "$(dirname "$0")"

PORT=5557
LOG=/tmp/tunnel_5557.log
CF_PID=""

cleanup() {
    if [ -n "$CF_PID" ]; then
        kill "$CF_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

# ── Check cloudflared is installed
if ! command -v cloudflared >/dev/null 2>&1; then
    echo "❌ cloudflared not installed. Install it:"
    echo "   wget -q https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb"
    echo "   sudo dpkg -i cloudflared-linux-amd64.deb"
    exit 1
fi

# ── Kill any stale tunnel for this port
pkill -f "cloudflared.*tunnel.*localhost:$PORT" 2>/dev/null || true
sleep 1

# ── Start cloudflared in background
echo "🚀 Starting Cloudflare tunnel for localhost:$PORT ..."
cloudflared tunnel --url "http://localhost:$PORT" --no-autoupdate > "$LOG" 2>&1 &
CF_PID=$!

# ── Wait for URL to appear (up to 30s)
URL=""
for i in {1..30}; do
    URL=$(grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' "$LOG" 2>/dev/null | head -1 || true)
    [ -n "$URL" ] && break
    sleep 1
done

if [ -z "$URL" ]; then
    echo "❌ No URL in 30s. Check $LOG"
    exit 1
fi

# ── Print the URL in a big banner
echo ""
echo "════════════════════════════════════════════════════════════"
echo "  🌐 CLOUDFLARE URL : $URL"
echo "  📡 API            : $URL/api/login"
echo "  📊 Dashboard      : $URL/multi?n=4"
echo "  🔍 Monitor        : $URL/monitor?key=ABCD1234"
echo "════════════════════════════════════════════════════════════"
echo ""

# Save so you can cat it later
echo "$URL" > public_url_5557.txt

# ── Env for Gunicorn
export GUNICORN=1
export WAF_POOL_SIZE="${WAF_POOL_SIZE:-3}"
export WAF_WARM_PAGES="${WAF_WARM_PAGES:-3}"
export WEB_CONCURRENCY="${WEB_CONCURRENCY:-4}"
export GUNICORN_THREADS="${GUNICORN_THREADS:-4}"
export GUNICORN_TIMEOUT="${GUNICORN_TIMEOUT:-180}"
export START_TUNNEL=0
export PUBLIC_URL="$URL"

# ── Start Gunicorn in foreground
gunicorn -c gunicorn_5557.py server5557:app
