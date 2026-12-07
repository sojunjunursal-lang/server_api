#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export GUNICORN=1
export WAF_POOL_SIZE="${WAF_POOL_SIZE:-3}"
export WAF_WARM_PAGES="${WAF_WARM_PAGES:-3}"
export WEB_CONCURRENCY="${WEB_CONCURRENCY:-4}"
export GUNICORN_THREADS="${GUNICORN_THREADS:-4}"
export GUNICORN_TIMEOUT="${GUNICORN_TIMEOUT:-180}"
# set START_TUNNEL=1 to let master open cloudflared once
export START_TUNNEL="${START_TUNNEL:-0}"

pip install -q gunicorn 2>/dev/null || true
exec gunicorn -c gunicorn_5556.py hostserver:app
