# -*- coding: utf-8 -*-
# author: Tyraaah
"""
hostserver.py — MLBB WAF Solver + Proxy Login
Strictly SINGLE-ATTEMPT. Bulletproof Xvfb & Library path handling.
"""

import hashlib, json, sys, time, random, string, threading, uuid, os, re, subprocess, queue, math, asyncio, shutil
from flask import Flask, request, jsonify
from urllib.parse import urlparse

for _stream in (sys.stdout, sys.stderr):
    try: _stream.reconfigure(encoding='utf-8', errors='backslashreplace')
    except Exception: pass

# ─── NATIVE XVFB STARTUP (FIXED) ───
# Set Chromium libs for Python/Chromium
os.environ["LD_LIBRARY_PATH"] = os.path.expanduser("~/libs/usr/lib/x86_64-linux-gnu") + ":" + os.environ.get("LD_LIBRARY_PATH", "")
XVFB_BIN = os.path.expanduser("~/xvfb/usr/bin/Xvfb")

if not os.environ.get("DISPLAY"):
    print("  * Starting native Xvfb on :99 ...", flush=True)
    try:
        # Create a clean env for Xvfb (remove LD_LIBRARY_PATH so it finds system libc6)
        xvfb_env = os.environ.copy()
        if "LD_LIBRARY_PATH" in xvfb_env:
            del xvfb_env["LD_LIBRARY_PATH"]
        
        subprocess.Popen([XVFB_BIN, ":99", "-screen", "0", "1280x1024x24"], 
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=xvfb_env)
        os.environ["DISPLAY"] = ":99"
        time.sleep(1.5) # Give it a moment to bind
        print("  \033[92m* Xvfb started successfully.\033[0m", flush=True)
    except Exception as e:
        print(f"  \033[91m* Failed to start Xvfb: {e}\033[0m", flush=True)

try:
    from curl_cffi.requests import Session
except ImportError:
    print("[!] pip install curl_cffi flask"); sys.exit(1)

try:
    from cloakbrowser import launch_async
    _HAS_BROWSER = True
except ImportError:
    _HAS_BROWSER = False
    print("[!] cloakbrowser not installed", flush=True)

app = Flask(__name__)

LOGIN_URL  = 'https://accountmtapi.mobilelegends.com'
LOGIN_PAGE = 'https://mtacc.mobilelegends.com/v3.0/inapp/loginbyemail'
HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 5555

# ─── TIMEOUTS ───
WAF_FETCH_TIMEOUT_S = 25
FETCH_TIMEOUT_MS = 20000
POLL_INTERVAL_S = 0.1
WARM_SIZE = 3

# ─── CLOUDFLARE TUNNEL ───
_tunnel_proc = None
_tunnel_url = None
_tunnel_lock = threading.Lock()

def _start_public_tunnel(port):
    global _tunnel_proc, _tunnel_url
    with _tunnel_lock:
        if _tunnel_url: return _tunnel_url
        cf = shutil.which("cloudflared") or shutil.which("cloudflared.exe")
        if not cf: return None
        print(f"  \033[96m* Starting Cloudflare Quick Tunnel → localhost:{port} ...\033[0m", flush=True)
        try:
            proc = subprocess.Popen([cf, "tunnel", "--url", f"http://localhost:{port}", "--no-autoupdate"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1, encoding="utf-8", errors="replace")
        except Exception: return None
        _tunnel_proc = proc
        ready = threading.Event()
        
        def _reader():
            global _tunnel_url
            pat = re.compile(r"https://[a-zA-Z0-9-]+\.trycloudflare\.com")
            for line in proc.stdout:
                if _tunnel_url: continue
                m = pat.search(line)
                if m:
                    _tunnel_url = m.group(0)
                    print(f"\n  \033[92m* PUBLIC URL: {m.group(0)}\033[0m\n", flush=True)
                    try:
                        with open(os.path.join(HERE, 'public_url_5555.txt'), "w", encoding="utf-8") as f: f.write(m.group(0) + "\n")
                    except Exception: pass
                    ready.set()
                    
        threading.Thread(target=_reader, daemon=True).start()
        
        try:
            ready.wait(timeout=40) # Increased timeout
        except KeyboardInterrupt:
            print("\n  * Tunnel startup cancelled.")
            sys.exit(0)
            
        return _tunnel_url

# ─── PROXY PARSING ───
def _normalize_proxy(proxy_str):
    if not proxy_str: return None
    p = str(proxy_str).strip()
    if not p: return None
    if p.startswith(('http://', 'https://', 'socks5://', 'socks4://')): return p
    parts = p.split(':')
    if len(parts) == 4: return f"http://{parts[2]}:{parts[3]}@{parts[0]}:{parts[1]}"
    return "http://" + p

def _parse_proxy_for_browser(proxy_str):
    url = _normalize_proxy(proxy_str)
    if not url: return None
    try:
        u = urlparse(url)
        if not u.hostname or not u.port: return None
        scheme = u.scheme if u.scheme in ('http', 'https', 'socks5', 'socks4') else 'http'
        cfg = {'server': f"{scheme}://{u.hostname}:{u.port}"}
        if u.username: cfg['username'] = u.username
        if u.password: cfg['password'] = u.password
        return cfg
    except Exception: return None

# ─── DEVICES ───
DEVICES = [
    {'model':'SM-A055F','build':'AP3A.240905.015.A2','ver':'15','imp':'chrome','cv':'131.0.6778.200','brand':'"Chromium";v="131","Not_A Brand";v="24"'},
    {'model':'SM-G990B','build':'UP1A.231005.007',   'ver':'14','imp':'chrome','cv':'126.0.6478.188','brand':'"Chromium";v="126","Not/A)Brand";v="8"'},
    {'model':'Pixel 7', 'build':'AP2A.240905.003',   'ver':'14','imp':'chrome','cv':'130.0.6723.116','brand':'"Chromium";v="130","Not?A_Brand";v="99"'},
]

def _make_ua(dev):
    return (f"Mozilla/5.0 (Linux; Android {dev['ver']}; {dev['model']} Build/{dev['build']}; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/{dev['cv']} Mobile Safari/537.36;UniWebView;mtakit")

def _make_sec_headers(dev):
    return {
        'Sec-Ch-Ua': f'{dev["brand"]}', 'Sec-Ch-Ua-Mobile': '?1', 'Sec-Ch-Ua-Platform': '"Android"',
        'Sec-Ch-Ua-Full-Version': dev['cv'], 'Sec-Ch-Ua-Model': f'"{dev["model"]}"', 'Sec-Ch-Ua-Platform-Version': f'"{dev["ver"]}.0.0"',
    }

# ─── ASYNCIO BROWSER POOL ───
_waf_loop = None
_waf_loop_ready = threading.Event()
_warm_queue = None
_warm_init = None
_warm_browser = None

def _ensure_waf_loop():
    global _waf_loop
    with threading.Lock():
        if _waf_loop is not None: return _waf_loop
        _waf_loop = asyncio.new_event_loop()
        def _run():
            asyncio.set_event_loop(_waf_loop)
            _waf_loop_ready.set()
            _waf_loop.run_forever()
        threading.Thread(target=_run, daemon=True).start()
        _waf_loop_ready.wait(timeout=5)
        return _waf_loop

async def _get_pool_browser():
    global _warm_browser
    if _warm_browser is None: _warm_browser = await launch_async(headless=False, humanize=True)
    return _warm_browser

async def _make_warm_page(browser, wid=0):
    ctx = await browser.new_context(has_touch=True)
    page = await ctx.new_page()
    page.set_default_timeout(20000)
    try: await page.goto(LOGIN_PAGE, wait_until="domcontentloaded", timeout=15000)
    except Exception: pass
    return (ctx, page, wid, 0)

async def _init_warm_pool():
    global _warm_queue, _warm_browser, _warm_init
    if _warm_queue is not None: return
    _warm_browser = await _get_pool_browser()
    _warm_queue = asyncio.Queue()
    _warm_init = asyncio.Event()
    async def _prime():
        for wid in range(WARM_SIZE):
            try: _warm_queue.put_nowait(await _make_warm_page(_warm_browser, wid))
            except Exception: pass
        _warm_init.set()
        print(f"  \033[92m* Warm pool ready ({WARM_SIZE} pages)\033[0m", flush=True)
    asyncio.ensure_future(_prime())

async def _acquire_warm():
    if _warm_queue is None: await _init_warm_pool()
    try: await asyncio.wait_for(_warm_init.wait(), timeout=15)
    except asyncio.TimeoutError: pass
    try: return await asyncio.wait_for(_warm_queue.get(), timeout=15)
    except asyncio.TimeoutError: return await _make_warm_page(_warm_browser, 0)

# ─── SLIDER SOLVER ───
FETCH_HEADERS = {
    "Content-Type": "application/json", "Accept": "application/json, text/plain, */*",
    "X-Requested-With": "com.mobile.legends", "Referer": LOGIN_PAGE, "Origin": "https://mtacc.mobilelegends.com",
}

def _abortable_fetch_js(body, var_name, abort_var):
    return (
        f"(()=>{{try{{if(window.{abort_var})window.{abort_var}.abort();}}catch(e){{}}"
        f"const ctl=new AbortController();window.{abort_var}=ctl;"
        f"const tm=setTimeout(()=>{{try{{ctl.abort();}}catch(e){{}}}},{FETCH_TIMEOUT_MS});"
        f"window.{var_name}=fetch('{LOGIN_URL}/',{{method:'POST',credentials:'include',"
        f"headers:{json.dumps(FETCH_HEADERS)},body:{json.dumps(body)},signal:ctl.signal}})"
        f".then(r=>r.text()).catch(e=>'FETCH_ERR:'+((e&&e.name==='AbortError')?'timeout_abort':(e&&e.message||e)))"
        f".finally(()=>clearTimeout(tm));}})();"
    )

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
    try:
        if not await page.evaluate("()=>!!document.getElementById('aliyunCaptcha-sliding-slider')"): return True
        await page.wait_for_function("()=>{const s=document.getElementById('aliyunCaptcha-sliding-slider');if(!s) return false;const r=s.getBoundingClientRect();return r.width>10 && r.height>10;}", timeout=3000)
    except Exception: return False

    box = await page.evaluate("""()=>{const s=document.getElementById('aliyunCaptcha-sliding-slider');if(!s) return null;
        const r=s.getBoundingClientRect();const w=s.closest('#aliyunCaptcha-sliding-wrapper')||s.parentElement;
        const pr=w?w.getBoundingClientRect():r;return {x:r.x,y:r.y,w:r.width,h:r.height,mt:pr.width-r.width};}""")
    if not box: return False

    try: pre_acw = {c["name"] for c in await ctx.cookies() if c["name"].startswith("acw")}
    except Exception: pre_acw = set()

    dist = min(290.0, max(40.0, box.get("mt", 280.0)))
    verify_ok = {"value": False}

    async def on_response(response):
        if not any(k in (response.url or "") for k in ("verify","slideVerify","captcha","_____tmd_____")): return
        try:
            text = await response.text()
            if ('"VerifyResult":true' in text or '"success":true' in text or '"Success":true' in text): verify_ok["value"] = True
        except Exception: pass
    page.on("response", on_response)

    sx = box["x"] + box["w"] / 2
    sy = box["y"] + box["h"] / 2
    dragged = await _human_drag(ctx, page, sx, sy, dist)

    solved = False
    if dragged:
        for _ in range(50):
            if verify_ok["value"]: solved = True; break
            try: names = {c["name"] for c in await ctx.cookies()}
            except Exception: names = set()
            if {n for n in names if n.startswith("acw")} - pre_acw: solved = True; break
            try: still = await page.evaluate("()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
            except Exception: still = True
            if not still: solved = True; break
            await asyncio.sleep(0.1)

    try: page.remove_listener("response", on_response)
    except Exception: pass
    return solved

async def _poll_login_attempt(page, ctx, wid, promise_var, abort_var, max_wait_s):
    started = time.time()
    while time.time() - started < max_wait_s:
        try:
            combined = await page.evaluate("""async(pvar)=>{
                const slider = !!document.getElementById('aliyunCaptcha-sliding-slider');
                if (slider) return {slider:true, res:'__PENDING__'};
                if (!window[pvar]) return {slider:false, res:'__PENDING__'};
                const t = new Promise(r=>setTimeout(()=>r('__PENDING__'), 50));
                return {slider:false, res:await Promise.race([window[pvar], t])};}""", promise_var)
        except Exception: combined = {"slider": False, "res": "__PENDING__"}

        if combined.get("res") and combined["res"] != "__PENDING__": return combined["res"]
        if combined.get("slider"):
            ok = await _solve_waf_in_page(page, ctx, wid)
            if not ok: await asyncio.sleep(0.5)
        await asyncio.sleep(POLL_INTERVAL_S)
    return None

# ─── CORE BROWSER LOGIN ───
def _body3(account, pwd):
    p = {"account": account, "md5pwd": hashlib.md5(pwd.encode()).hexdigest()}
    l = "".join(f"{k}={p[k]}&" for k in sorted(dict(p, country="")) if p[k] is not None)
    sign = hashlib.md5((l + "op=new_login_pwd").encode()).hexdigest()
    return json.dumps({"op": "new_login_pwd", "sign": sign, "params": dict(p, country=""), "lang": "en"}, separators=(",", ":"))

async def _async_browser_login(account, password, user_proxy=None):
    if not _HAS_BROWSER: return None, "browser_not_available"
    body = _body3(account, password)

    browser = None
    ctx = None
    page = None
    fresh_ctx = False

    if user_proxy:
        proxy_cfg = _parse_proxy_for_browser(user_proxy)
        if not proxy_cfg: return None, f"bad_proxy:{str(user_proxy)[:60]}"
        try:
            browser = await _get_pool_browser()
            ctx = await browser.new_context(has_touch=True, proxy=proxy_cfg)
            page = await ctx.new_page()
            page.set_default_timeout(20000)
            try: await page.goto(LOGIN_PAGE, wait_until="domcontentloaded", timeout=15000)
            except Exception: return None, "proxy_dead_or_timeout"
            fresh_ctx = True
        except Exception as e: return None, f"proxy_ctx:{type(e).__name__}"
    else:
        try:
            await _get_pool_browser()
            await _init_warm_pool()
            ctx, page, wid, _ = await _acquire_warm()
        except Exception as e: return None, f"pool_acquire:{type(e).__name__}"

    txt = ""
    try:
        promise_var, abort_var = f"__p1", f"__a1"
        await page.evaluate(_abortable_fetch_js(body, promise_var, abort_var))
        
        res = await _poll_login_attempt(page, ctx, -1, promise_var, abort_var, max_wait_s=WAF_FETCH_TIMEOUT_S)
        if res: txt = res
        
        if fresh_ctx:
            try: await ctx.close()
            except Exception: pass
        else:
            _warm_queue.put_nowait((ctx, page, -1, 0))
            
        return txt, None
    except Exception as e:
        return None, f"browser_error:{type(e).__name__}"

def _browser_login(account, password, user_proxy=None):
    loop = _ensure_waf_loop()
    fut = asyncio.run_coroutine_threadsafe(_async_browser_login(account, password, user_proxy), loop)
    try: return fut.result(timeout=WAF_FETCH_TIMEOUT_S + 5)
    except Exception as e: return None, f"timeout_or_error:{e}"

# ══════════════════════════════════════════════════════════════════════════
#  FLASK ROUTES
# ══════════════════════════════════════════════════════════════════════════
@app.route('/health', methods=['GET'])
def health(): return jsonify({"status": "ok"})

@app.route('/check', methods=['POST'])
@app.route('/api/login', methods=['POST'])
@app.route('/api/check', methods=['POST'])
def check():
    try:
        data = request.get_json(force=True, silent=True) or {}
        target = data.get('target', '')
        proxy_raw = data.get('proxy', '')
        
        if not target and data.get('account'): target = data.get('account') + ':' + data.get('password', '')
        if not target: return jsonify({"status": "fail", "error": "Missing target"}), 400

        account, password = target.split(':', 1) if ':' in target else (target, "")
        user_proxy = proxy_raw.strip() if proxy_raw else None

        txt, err = _browser_login(account, password, user_proxy)
        
        if err:
            return jsonify({"status": "fail", "error": err})

        if txt and txt.strip().startswith("{"):
            return jsonify({"status": "ok", "result": json.loads(txt)})
        
        if txt and txt.startswith("FETCH_ERR"):
            return jsonify({"status": "fail", "error": "Network Timeout / Proxy Dead"})
            
        return jsonify({"status": "fail", "error": "WAF Blocked or Invalid Credentials"})
        
    except Exception as e:
        return jsonify({"status": "fail", "error": f"Server error: {str(e)}"}), 500

# ══════════════════════════════════════════════════════════════════════════
#  BOOT & GUNICORN
# ══════════════════════════════════════════════════════════════════════════
_browser_pool_started = False
def ensure_pool_started():
    global _browser_pool_started
    if not _browser_pool_started:
        _browser_pool_started = True
        _ensure_waf_loop()
        async def _boot():
            try:
                await _get_pool_browser()
                await _init_warm_pool()
            except Exception as e: print(f"  * Boot pool error: {e}")
        asyncio.run_coroutine_threadsafe(_boot(), _ensure_waf_loop())

ensure_pool_started()

if __name__ == '__main__':
    print(f"  \033[92m* Server booting on port {PORT}\033[0m")
    _start_public_tunnel(PORT)

    try:
        from gunicorn.app.base import BaseApplication
        class StandaloneApplication(BaseApplication):
            def __init__(self, app, options=None):
                self.options = options or {}
                self.application = app
                super().__init__()
            def load_config(self):
                for key, value in self.options.items():
                    if key in self.cfg.settings and value is not None:
                        self.cfg.set(key.lower(), value)
            def load(self): return self.application

        options = {
            'bind': f'127.0.0.1:{PORT}',
            'workers': 1,
            'threads': 12,
            'worker_class': 'gthread', 
            'timeout': 60,
        }
        print(f"  \033[92m* Starting Gunicorn (1 Worker, 12 Threads) on port {PORT}...\033[0m")
        StandaloneApplication(app, options).run()
        
    except ImportError:
        app.run(host='127.0.0.1', port=PORT, threaded=True)
