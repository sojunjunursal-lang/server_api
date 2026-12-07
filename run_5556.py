cd ~/server_api

cat > run_5556.sh <<'EOF'
#!/usr/bin/env bash
# run_5556.sh — Cloudflare Quick Tunnel + Gunicorn (per-worker Xvfb)
# 4 workers × 4 browsers = 16 concurrent checks
set -euo pipefail
cd "$(dirname "$0")"

PORT=5556
LOG=/tmp/tunnel_5556.log
CF_PID=""

cleanup() { [ -n "$CF_PID" ] && kill "$CF_PID" 2>/dev/null || true; }
trap cleanup EXIT INT TERM

# Kill anything already holding the port
if command -v fuser >/dev/null 2>&1; then
    fuser -k "${PORT}/tcp" 2>/dev/null || true
fi
pkill -f "hostserver.py" 2>/dev/null || true
pkill -f "gunicorn.*hostserver" 2>/dev/null || true
pkill -f "cloudflared.*tunnel.*localhost:${PORT}" 2>/dev/null || true
sleep 2

if ! command -v cloudflared >/dev/null 2>&1; then
    echo "❌ cloudflared not installed."
    exit 1
fi

echo "🚀 Starting Cloudflare tunnel for localhost:$PORT ..."
cloudflared tunnel --url "http://localhost:$PORT" --no-autoupdate > "$LOG" 2>&1 &
CF_PID=$!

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

# ── NEW TUNED VALUES ──
export GUNICORN=1
export WAF_POOL_SIZE="${WAF_POOL_SIZE:-4}"          # 4 browsers per worker
export WAF_WARM_PAGES="${WAF_WARM_PAGES:-2}"
export WEB_CONCURRENCY="${WEB_CONCURRENCY:-4}"      # 4 workers
export GUNICORN_THREADS="${GUNICORN_THREADS:-16}"   # 16 threads each
export GUNICORN_TIMEOUT="${GUNICORN_TIMEOUT:-300}"
unset DISPLAY 2>/dev/null || true

echo "🚀 Starting Gunicorn (workers=$WEB_CONCURRENCY, threads=$GUNICORN_THREADS, browsers=$((WEB_CONCURRENCY * WAF_POOL_SIZE)) total)..."
echo "    Each worker will start its own Xvfb on boot."
echo ""

exec gunicorn -c gunicorn_5556.py hostserver:app
EOF

chmod +x run_5556.sh
