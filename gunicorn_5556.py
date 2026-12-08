# Gunicorn — hostserver :5556 — 5 workers WSGI
import os

bind = os.environ.get("BIND", "0.0.0.0:5556")
workers = int(os.environ.get("WEB_CONCURRENCY", "5"))
threads = int(os.environ.get("GUNICORN_THREADS", "4"))
worker_class = "gthread"
timeout = int(os.environ.get("GUNICORN_TIMEOUT", "180"))
graceful_timeout = 30
keepalive = 5
max_requests = int(os.environ.get("GUNICORN_MAX_REQUESTS", "300"))
max_requests_jitter = 50
preload_app = False
capture_output = True
accesslog = "-"
errorlog = "-"
loglevel = os.environ.get("LOG_LEVEL", "info")


def on_starting(server):
    os.environ["GUNICORN"] = "1"
    print(f"* Gunicorn master workers={workers} threads={threads} bind={bind}", flush=True)


def post_fork(server, worker):
    os.environ["GUNICORN"] = "1"
    try:
        import hostserver as mod
        mod._gunicorn_worker_boot()
    except Exception as e:
        print(f"* post_fork boot failed: {e}", flush=True)


def when_ready(server):
    # optional single tunnel from master
    if os.environ.get("START_TUNNEL", "0") != "1":
        return
    try:
        import hostserver as mod
        url = mod._start_public_tunnel(mod.PORT)
        print(f"* PUBLIC URL: {url}", flush=True)
    except Exception as e:
        print(f"* tunnel skip: {e}", flush=True)
