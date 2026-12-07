# Gunicorn config — hostserver port 5556
import os
import multiprocessing

bind = os.environ.get("BIND", "0.0.0.0:5556")
workers = int(os.environ.get("WEB_CONCURRENCY", "4"))
threads = int(os.environ.get("GUNICORN_THREADS", "4"))
worker_class = "gthread"
timeout = int(os.environ.get("GUNICORN_TIMEOUT", "180"))
graceful_timeout = 30
keepalive = 5
max_requests = int(os.environ.get("GUNICORN_MAX_REQUESTS", "200"))
max_requests_jitter = 40
preload_app = False  # each worker owns its browser pool — do not preload
capture_output = True
accesslog = "-"
errorlog = "-"
loglevel = os.environ.get("LOG_LEVEL", "info")
# browser + login can be heavy
worker_connections = 1000


def on_starting(server):
    os.environ["GUNICORN"] = "1"
    print(f"* Gunicorn master starting workers={workers} threads={threads} bind={bind}", flush=True)


def post_fork(server, worker):
    os.environ["GUNICORN"] = "1"
    # Import after fork so browser/Xvfb bind to this worker only
    try:
        import hostserver as mod
        mod._gunicorn_worker_boot()
    except Exception as e:
        print(f"* post_fork boot failed: {e}", flush=True)


def when_ready(server):
    # Optional: start cloudflared once from master (not per worker)
    if os.environ.get("START_TUNNEL", "0") == "1":
        try:
            import hostserver as mod
            url = mod._start_public_tunnel(mod.PORT)
            print(f"* tunnel (master): {url}", flush=True)
        except Exception as e:
            print(f"* tunnel start skipped: {e}", flush=True)
