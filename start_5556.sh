#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

# free port 5556
fuser -k 5556/tcp 2>/dev/null || true
pkill -f "gunicorn.*5556" 2>/dev/null || true
pkill -f "hostserver.py" 2>/dev/null || true
sleep 1

export GUNICORN=1
export WAF_POOL_SIZE="${WAF_POOL_SIZE:-2}"
export WAF_WARM_PAGES="${WAF_WARM_PAGES:-2}"
export WEB_CONCURRENCY="${WEB_CONCURRENCY:-5}"
export GUNICORN_THREADS="${GUNICORN_THREADS:-4}"
export GUNICORN_TIMEOUT="${GUNICORN_TIMEOUT:-180}"
export START_TUNNEL="${START_TUNNEL:-1}"

python3 -m pip install -q gunicorn 2>/dev/null || true
echo "* starting hostserver gunicorn :5556 workers=$WEB_CONCURRENCY"
exec gunicorn -c gunicorn_5556.py hostserver:app
