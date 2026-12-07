# gunicorn_5556.py
#
# Tuned for a server with ~47 GB RAM.
#   - 4 workers × 4 browsers = 16 concurrent browser checks
#   - 16 threads per worker  = 64 request slots total
#   - ~6 GB RAM in use, ~36 GB free headroom
#
# ⚠️ preload_app MUST be False. Each worker needs its own Xvfb + browser pool.
import os

bind         = "0.0.0.0:5556"

# PYTHON PROCESSES (each starts its own Xvfb + browser pool)
workers      = int(os.environ.get("WEB_CONCURRENCY", 4))

# THREADS PER WORKER (how many requests can be in-flight at once)
threads      = int(os.environ.get("GUNICORN_THREADS", 16))

timeout      = int(os.environ.get("GUNICORN_TIMEOUT", 300))
worker_class = "gthread"

# ⚠️ MUST be False — each worker imports hostserver.py fresh
# and starts its OWN Xvfb display + its OWN browser pool.
# If True, master starts one Xvfb that all workers share → crashes.
preload_app  = False


def on_starting(server):
    """Runs once in the master process before workers fork."""
    os.environ.setdefault("WAF_POOL_SIZE", "4")     # browsers per worker
    os.environ.setdefault("WAF_WARM_PAGES", "2")    # warm contexts per browser
    print(
        f"  * Gunicorn master pid={os.getpid()} "
        f"workers={workers} threads={threads} "
        f"pool_per_worker={os.environ['WAF_POOL_SIZE']} "
        f"(total_browsers={workers * int(os.environ['WAF_POOL_SIZE'])})",
        flush=True,
    )


def post_fork(server, worker):
    """Runs in each worker after fork — logs its Xvfb display."""
    print(
        f"  * Worker boot pid={worker.pid} DISPLAY={os.environ.get('DISPLAY','?')}",
        flush=True,
    )
