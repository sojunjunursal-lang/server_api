#!/usr/bin/env bash
# run_5556.sh — Cloudflare Quick Tunnel + Gunicorn (per-worker Xvfb)
#
# Tuned for ~47 GB RAM VPS:
#   4 workers × 4 browsers = 16 concurrent checks
#   16 threads per worker  = 64 request slots
#
# Usage:
#   chmod +x run_5556.sh
#   unset DISPLAY
#   ./run_5556.sh
#
# The Cloudflare URL is printed in a banner AND saved to public_url.txt.
set -euo pipefail
cd "$(dirname "$0")"

PORT=5556
LOG=/tmp/tunnel_5556.log
CF_PID=""

cleanup() {
    [ -n "$CF_PID" ] && kill "$CF_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# ── Kill anything already holding the port (self-heal on restart)
if command -v fuser >/dev/null 2>&1; then
    fuser -k "${PORT}/tcp" 2>/dev/null || true
fi
pkill -f "hostserver.py" 2>/dev/null || true
pkill -f "gunicorn.*hostserver" 2>/dev/null || true
pkill -f "cloudflared.*tunnel.*localhost:${PORT}" 2>/dev/null || true
sleep 2

# ── Sanity: cloudflared must exist
if ! command -v cloudflared >/dev/null 2>&1; then
    echo "❌ cloudflared not installed."
    echo "   Install (no sudo needed):"
    echo "     mkdir -p ~/bin"
    echo "     wget -q https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64 -O ~/bin/cloudflared"
    echo "     chmod +x ~/bin/cloudflared"
    echo "     export PATH=\"\$HOME/bin:\$PATH\""
    exit 1
fi

# ── Start Cloudflare Quick Tunnel
echo "🚀 Starting Cloudflare tunnel for localhost:$PORT ..."
cloudflared tunnel --url "http://localhost:$PORT" --no-autoupdate > "$LOG" 2>&1 &
CF_PID=$!

# ── Wait for URL (up to 30s)
URL=""
for i in {1..30}; do
    URL=$(grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' "$LOG" 2>/dev/null | head -1 || true)
    [ -n "$URL" ] && break
    sleep 1
done

if [ -z "$URL" ]; then
    echo "❌ Cloudflare URL not found in 30s. Check $LOG"
    exit 1
fi

# ── Print the URL in a big visible banner
echo ""
echo "════════════════════════════════════════════════════════════"
echo "  🌐 CLOUDFLARE URL : $URL"
echo "  📡 API            : $URL/api/login"
echo "  📊 Dashboard      : $URL/multi?n=4"
echo "  🔍 Monitor        : $URL/monitor?key=ABCD1234"
echo "════════════════════════════════════════════════════════════"
echo ""
echo "$URL" > public_url.txt
echo "  (URL also saved to public_url.txt)"
echo ""

# ── Env for Gunicorn
# To override any of these, prefix the command:
#   WEB_CONCURRENCY=6 WAF_POOL_SIZE=5 ./run_5556.sh
export GUNICORN=1
export WAF_POOL_SIZE="${WAF_POOL_SIZE:-4}"          # 4 browsers per worker
export WAF_WARM_PAGES="${WAF_WARM_PAGES:-2}"        # 2 warm contexts
export WEB_CONCURRENCY="${WEB_CONCURRENCY:-4}"      # 4 workers
export GUNICORN_THREADS="${GUNICORN_THREADS:-16}"   # 16 threads per worker
export GUNICORN_TIMEOUT="${GUNICORN_TIMEOUT:-300}"

# ⚠️ CRITICAL — must NOT be set, or each worker skips starting its own Xvfb
unset DISPLAY 2>/dev/null || true

echo "🚀 Starting Gunicorn (workers=$WEB_CONCURRENCY, threads=$GUNICORN_THREADS, browsers=$((WEB_CONCURRENCY * WAF_POOL_SIZE)) total)..."
echo "    Each worker will start its own Xvfb on boot."
echo ""

exec gunicorn -c gunicorn_5556.py hostserver:app
