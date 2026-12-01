# -*- coding: utf-8 -*-
# author: Tyraaah
"""
hostserver.py — minimal WAF solver + MLBB login + bind/rebind email

Endpoints:
  POST /api/login        — login via browser, returns guid/session/cookies
  POST /api/bind_email   — 2-phase bind/rebind (send code → confirm)
  POST /api/browser_op   — fire any {op, params} through a warm page
  POST /api/capture_bind — login, open bind page, click send, capture op
  POST /api/kill         — reset warm pool
  GET  /api/status       — health
  GET  /                 — text health
"""
import hashlib, json, sys, time, random, string, threading, uuid, os, math, asyncio
from flask import Flask, Response, request, jsonify

for _stream in (sys.stdout, sys.stderr):
    try: _stream.reconfigure(encoding='utf-8', errors='backslashreplace')
    except Exception: pass

try:
    from cloakbrowser import launch_async
    _HAS_BROWSER = True
except ImportError:
    _HAS_BROWSER = False
    print("[!] cloakbrowser not installed — browser routes will 502", flush=True)

app = Flask(__name__)

# ══════════════════════════════════════════════════════════════════════════
#  CONFIG
# ══════════════════════════════════════════════════════════════════════════
LOGIN_URL       = 'https://accountmtapi.mobilelegends.com'
LOGIN_PAGE      = 'https://mtacc.mobilelegends.com/v3.0/inapp/loginbyemail'
BIND_PAGE       = 'https://mtacc.mobilelegends.com/v3.0/inapp/bindemail'
WAF_FETCH_URL   = LOGIN_URL + '/'
PORT            = int(os.getenv("WAF_PORT", "5555"))

WARM_SIZE       = int(os.getenv('WAF_WARM_PAGES', '3'))
WARM_REBUILD    = int(os.getenv('WAF_WARM_REBUILD', '20'))
SOLVE_TIMEOUT_S = int(os.getenv('WAF_SOLVE_TIMEOUT', '45'))
FETCH_TIMEOUT_MS = int(os.getenv('WAF_FETCH_TIMEOUT_MS', '30000'))
POLL_INTERVAL_S = float(os.getenv('WAF_POLL_INTERVAL', '0.08'))
_DEBUG          = os.getenv('WAF_DEBUG', '1') != '0'

def dbg(m):
    if _DEBUG: print(f"  DBG {m}", flush=True)

# ══════════════════════════════════════════════════════════════════════════
#  BROWSER + WARM PAGE POOL
# ══════════════════════════════════════════════════════════════════════════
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
        dbg(f"w{wid} goto failed: {str(e)[:100]}")
    try:
        await page.wait_for_selector("#aliyunCaptcha-sliding-slider", timeout=4000)
        ok, reason = await _solve_waf_in_page(page, ctx, wid)
        if ok: await asyncio.sleep(0.5)
    except Exception:
        pass
    for _ in range(20):
        try:
            has = await page.evaluate("()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
            if not has: break
        except Exception: break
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
        try:
            await ctx.clear_cookies()
        except Exception:
            pass
        if uses + 1 >= WARM_REBUILD:
            try: await ctx.close()
            except Exception: pass
            browser = _warm_browser or await _get_waf_browser()
            _warm_queue.put_nowait(await _make_warm_page(browser, wid))
            return
        await page.goto("about:blank", wait_until="commit", timeout=8000)
        await page.goto(LOGIN_PAGE, wait_until="domcontentloaded", timeout=20000)
        try:
            has = await page.evaluate("()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
            if has:
                await _solve_waf_in_page(page, ctx, wid)
                await asyncio.sleep(0.5)
        except Exception:
            pass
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
        try:
            browser = _warm_browser or await _get_waf_browser()
            _warm_queue.put_nowait(await _make_warm_page(browser, wid))
        except Exception:
            pass

def _spawn_rearm(ctx, page, wid, uses):
    asyncio.ensure_future(_rearm(ctx, page, wid, uses))

# ══════════════════════════════════════════════════════════════════════════
#  SLIDER SOLVER
# ══════════════════════════════════════════════════════════════════════════
async def _dispatch(cdp, etype, x, y, keep=False):
    pts = [] if keep else [{"x": float(x), "y": float(y),
                            "radiusX": 6, "radiusY": 6, "force": 1, "id": 1}]
    try:
        await cdp.send("Input.dispatchTouchEvent", {"type": etype, "touchPoints": pts})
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
        present = await page.evaluate("()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
    except Exception:
        present = False
    if not present:
        return True, "no_slider"
    try:
        await page.wait_for_function(
            "()=>{const s=document.getElementById('aliyunCaptcha-sliding-slider');"
            "if(!s)return false;const r=s.getBoundingClientRect();"
            "return r.width>10&&r.height>10;}", timeout=5000)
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
    dist = min(290.0, max(40.0, box.get("mt", 280.0)))
    verify_ok = {"value": False}
    async def on_response(response):
        url = response.url or ""
        if not any(k in url for k in ("verify","slideVerify","captcha","_____tmd_____")):
            return
        try:
            text = await response.text()
            if ('"VerifyResult":true' in text or '"success":true' in text or '"Success":true' in text):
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
                still = await page.evaluate("()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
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

# ══════════════════════════════════════════════════════════════════════════
#  FETCH HELPERS
# ══════════════════════════════════════════════════════════════════════════
FETCH_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/plain, */*",
    "X-Requested-With": "com.mobile.legends",
    "Referer": LOGIN_PAGE,
    "Origin": "https://mtacc.mobilelegends.com",
}

def _abortable_fetch_js(body, var_name="__p", abort_var="__a", timeout_ms=None, url=None):
    if timeout_ms is None: timeout_ms = FETCH_TIMEOUT_MS
    fetch_url = url or WAF_FETCH_URL
    return (
        f"(()=>{{"
        f"try{{if(window.{abort_var})window.{abort_var}.abort();}}catch(e){{}}"
        f"const ctl=new AbortController();"
        f"window.{abort_var}=ctl;"
        f"const tm=setTimeout(()=>{{try{{ctl.abort();}}catch(e){{}}}},{timeout_ms});"
        f"window.{var_name}=fetch('{fetch_url}',{{method:'POST',credentials:'include',"
        f"headers:{json.dumps(FETCH_HEADERS)},body:{json.dumps(body)},signal:ctl.signal}})"
        f".then(r=>r.text())"
        f".catch(e=>'FETCH_ERR:'+((e&&e.name==='AbortError')?'timeout':(e&&e.message||e)))"
        f".finally(()=>clearTimeout(tm));"
        f"}})();"
    )

def _abort_js(var_name, abort_var):
    return (f"()=>{{try{{if(window.{abort_var})window.{abort_var}.abort()}}catch(e){{}};"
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
            ok, _r = await _solve_waf_in_page(page, ctx, wid)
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
                    if c2.get("slider"):
                        break
                    await asyncio.sleep(0.1)
                if time.time() >= deadline:
                    return None, solved, "post_solve_no_resubmit"
            else:
                await asyncio.sleep(0.3)
        await asyncio.sleep(POLL_INTERVAL_S)
    return None, solved, "poll_timeout"

async def _collect_cookies(ctx):
    cookies = {}
    try:
        for ck in await ctx.cookies():
            cookies[ck['name']] = ck['value']
    except Exception:
        pass
    return cookies

# ══════════════════════════════════════════════════════════════════════════
#  SIGN + LOGIN BODY
# ══════════════════════════════════════════════════════════════════════════
def _waf_sign(op, p):
    p = dict(p)
    p.setdefault("country", "")
    l = "".join(
        f"{k}={p[k]}&"
        for k in sorted(p)
        if p[k] is not None and k not in ("only_check", "sms_type")
    )
    return hashlib.md5((l + f"op={op}").encode()).hexdigest()

def _body3(account, pwd):
    p = {"account": account, "md5pwd": hashlib.md5(pwd.encode()).hexdigest()}
    return json.dumps({
        "op": "new_login_pwd",
        "sign": _waf_sign("new_login_pwd", p),
        "params": dict(p, country=""),
        "lang": "en",
    }, separators=(",", ":"))

def _describe(text, limit=200):
    t = str(text or "")
    snip = t[:limit].replace("\n", " ").replace("\r", " ")
    body = ""
    try:
        j = json.loads(t) if t.lstrip().startswith("{") else None
        if isinstance(j, dict):
            keys = [k for k in ("code", "message", "msg", "error") if k in j]
            body = " ".join(f"{k}={j[k]}" for k in keys)[:120]
    except Exception:
        pass
    return f"len={len(t)} head={snip!r}" + (f" json<{body}>" if body else "")

# ══════════════════════════════════════════════════════════════════════════
#  LOGIN
# ══════════════════════════════════════════════════════════════════════════
async def _async_browser_login(account, password):
    if not _HAS_BROWSER:
        return None, {}, "browser_not_available", None
    sid = uuid.uuid4().hex[:16]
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
                    has = await page.evaluate("()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
                except Exception:
                    has = False
                if not has: break
                ok_clr, _r = await _solve_waf_in_page(page, ctx, wid)
                await asyncio.sleep(0.4 if ok_clr else 0.5)
            promise_var = f"__loginP{attempt}"
            abort_var   = f"__loginA{attempt}"
            try:
                await page.evaluate(_abortable_fetch_js(body, promise_var, abort_var))
            except Exception:
                await asyncio.sleep(0.3)
                continue
            budget = max(15, SOLVE_TIMEOUT_S - 5)
            res, _solved, reason = await _poll_login_attempt(
                page, ctx, wid, promise_var, abort_var, attempt, budget)
            if res:
                txt = res
                break
            try:
                await page.evaluate(_abort_js(promise_var, abort_var))
            except Exception:
                pass
            if reason in ("post_solve_no_resubmit", "poll_timeout"):
                await asyncio.sleep(0.2); continue
            else:
                break
        for a in range(1, 5):
            try: await page.evaluate(_abort_js(f"__loginP{a}", f"__loginA{a}"))
            except Exception: pass
        cookies = await _collect_cookies(ctx)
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
    fut  = asyncio.run_coroutine_threadsafe(_async_browser_login(account, password), loop)
    try:
        return fut.result(timeout=SOLVE_TIMEOUT_S + 60)
    except Exception as e:
        return None, {}, f"timeout_or_error:{e}", None

# ══════════════════════════════════════════════════════════════════════════
#  BROWSER OP — fire any {op, params} with optional cookies
# ══════════════════════════════════════════════════════════════════════════
async def _async_browser_op(op, params, cookies=None, target_url=None):
    if not _HAS_BROWSER:
        return None, "browser_not_available"
    body_params = dict(params)
    if "country" not in body_params:
        body_params["country"] = ""
    body = json.dumps({
        "op": op,
        "sign": _waf_sign(op, params),
        "params": body_params,
        "lang": "en",
    }, separators=(",", ":"))
    fetch_url = target_url or WAF_FETCH_URL
    try:
        await _get_waf_browser()
        await _init_warm_pool()
        ctx, page, wid, uses = await _acquire_warm()
    except Exception as e:
        return None, f"pool_acquire:{type(e).__name__}:{str(e)[:120]}"
    try:
        if cookies:
            cookie_list = []
            for domain in ('.mobilelegends.com', '.moba5v5.com'):
                for k, v in cookies.items():
                    try:
                        cookie_list.append({
                            'name': k, 'value': str(v),
                            'domain': domain, 'path': '/',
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
                has = await page.evaluate("()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
            except Exception:
                has = False
            if not has: break
            await _solve_waf_in_page(page, ctx, wid)
            await asyncio.sleep(0.5)
        promise_var = "__opP"
        abort_var   = "__opA"
        try:
            await page.evaluate(_abortable_fetch_js(body, promise_var, abort_var, url=fetch_url))
        except Exception as e:
            _spawn_rearm(ctx, page, wid, uses)
            return None, f"fetch_eval:{e}"
        res, _, reason = await _poll_login_attempt(page, ctx, wid, promise_var, abort_var, 1, 15)
        try: await page.evaluate(_abort_js(promise_var, abort_var))
        except Exception: pass
        _spawn_rearm(ctx, page, wid, uses)
        if not res:
            return None, f"timeout ({reason})"
        return res, None
    except Exception as e:
        try: _spawn_rearm(ctx, page, wid, uses)
        except Exception: pass
        return None, f"{type(e).__name__}:{str(e)[:120]}"

def _browser_op(op, params, cookies=None, target_url=None):
    if not _HAS_BROWSER:
        return None, "browser_not_available"
    loop = _ensure_waf_loop()
    fut  = asyncio.run_coroutine_threadsafe(
        _async_browser_op(op, params, cookies=cookies, target_url=target_url), loop)
    try:
        return fut.result(timeout=40)
    except Exception as e:
        return None, f"timeout_or_error:{e}"

# ══════════════════════════════════════════════════════════════════════════
#  CAPTURE BIND — login in same ctx, then navigate to bind page + click
# ══════════════════════════════════════════════════════════════════════════
async def _async_capture_bind(account, password, email, country='in'):
    if not _HAS_BROWSER:
        return {'ok': False, 'error': 'browser_not_available'}
    try:
        await _get_waf_browser()
        await _init_warm_pool()
        ctx, page, wid, uses = await _acquire_warm()
    except Exception as e:
        return {'ok': False, 'error': f'pool_acquire: {e}'}

    captured = []
    def on_request(req):
        try:
            if 'accountmtapi' in req.url:
                captured.append({
                    'url': req.url,
                    'method': req.method,
                    'body': req.post_data,
                })
        except Exception:
            pass
    page.on("request", on_request)
    try:
        # solve any leftover slider
        for _ in range(15):
            try:
                has = await page.evaluate("()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
            except Exception:
                has = False
            if not has: break
            await _solve_waf_in_page(page, ctx, wid)
            await asyncio.sleep(0.5)

        # login
        login_body = _body3(account, password)
        pv, av = "__capLoginP", "__capLoginA"
        await page.evaluate(_abortable_fetch_js(login_body, pv, av))
        res, _, _ = await _poll_login_attempt(page, ctx, wid, pv, av, 1, 30)
        try: await page.evaluate(_abort_js(pv, av))
        except Exception: pass

        if not res or not res.startswith('{'):
            page.remove_listener("request", on_request)
            _spawn_rearm(ctx, page, wid, uses)
            return {'ok': False, 'error': 'login_failed', 'detail': res, 'captured': captured}
        try:
            lj = json.loads(res)
        except Exception:
            page.remove_listener("request", on_request)
            _spawn_rearm(ctx, page, wid, uses)
            return {'ok': False, 'error': 'login_parse', 'body': res[:200], 'captured': captured}
        if lj.get('code') != 0:
            page.remove_listener("request", on_request)
            _spawn_rearm(ctx, page, wid, uses)
            return {'ok': False, 'error': 'login_rejected', 'body': lj, 'captured': captured}

        # navigate to bind page (same ctx → cookies intact)
        try:
            await page.goto(BIND_PAGE, wait_until='domcontentloaded', timeout=30000)
        except Exception as e:
            page.remove_listener("request", on_request)
            _spawn_rearm(ctx, page, wid, uses)
            return {'ok': False, 'error': f'goto_bind: {e}', 'captured': captured}

        for _ in range(15):
            try:
                has = await page.evaluate("()=>!!document.getElementById('aliyunCaptcha-sliding-slider')")
            except Exception:
                has = False
            if not has: break
            await _solve_waf_in_page(page, ctx, wid)
            await asyncio.sleep(0.5)
        await asyncio.sleep(2)

        # fill email
        for sel in ['input[type="email"]', 'input[placeholder*="mail" i]',
                    'input[name*="mail" i]', 'input[type="text"]']:
            try:
                await page.fill(sel, email, timeout=4000)
                break
            except Exception:
                continue

        # click send
        keywords = ('send', 'code', 'verify', 'bind', 'submit',
                    'next', 'confirm', 'kirim', 'verifikasi')
        clicked = False
        for sel in ['button', '[role="button"]', '.btn', '.submit']:
            if clicked: break
            try:
                btns = await page.query_selector_all(sel)
                for btn in btns:
                    try: text = (await btn.inner_text()).lower()
                    except Exception: continue
                    if any(w in text for w in keywords):
                        await btn.click()
                        clicked = True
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
            'clicked': clicked,
            'hint': 'Look for POST with "op":"..." in body. Pass it back as op_send / op_confirm.',
        }
    except Exception as e:
        try: page.remove_listener("request", on_request)
        except Exception: pass
        try: _spawn_rearm(ctx, page, wid, uses)
        except Exception: pass
        return {'ok': False, 'error': str(e), 'captured': captured}

# ══════════════════════════════════════════════════════════════════════════
#  ROUTES
# ══════════════════════════════════════════════════════════════════════════
@app.route('/api/login', methods=['POST'])
def api_login():
    d = request.get_json(force=True) or {}
    account  = d.get('account')
    password = d.get('password')
    if not account or not password:
        return jsonify({'ok': False, 'error': 'missing account/password'}), 400
    print(f"  \033[96m* LOGIN {account[:20]}\033[0m", flush=True)
    txt, cookies, err, sid = _browser_login(account, password)
    if err:
        print(f"  \033[91m* login err: {err}\033[0m", flush=True)
        return jsonify({'ok': False, 'error': f'login_failed: {err}'}), 502
    try:
        lj = json.loads(txt or '{}')
    except Exception:
        return jsonify({'ok': False, 'error': 'login_body_parse',
                        'detail': _describe(txt)}), 502
    if lj.get('code') != 0:
        return jsonify({'ok': False, 'error': 'login_rejected', 'body': lj}), 400
    guid    = lj.get('guid')    or lj.get('data', {}).get('guid')
    session = lj.get('session') or lj.get('data', {}).get('session')
    print(f"  \033[92m* LOGIN OK guid={guid} name={lj.get('name') or lj.get('data',{}).get('name')}\033[0m", flush=True)
    return jsonify({
        'ok': True, 'guid': guid, 'session': session,
        'name': lj.get('name') or lj.get('data', {}).get('name'),
        'cookies': cookies, 'sid': sid, 'body': lj,
    })

@app.route('/api/bind_email', methods=['POST'])
def api_bind_email():
    d = request.get_json(force=True) or {}
    account     = d.get('account')
    password    = d.get('password')
    email       = d.get('email')
    email_code  = d.get('email_code')
    country     = d.get('country', 'in')
    mode        = d.get('mode', 'bind')     # 'bind' | 'rebind'
    op_send     = d.get('op_send')
    op_confirm  = d.get('op_confirm')
    target_url  = d.get('target_url')

    if not account or not password or not email:
        return jsonify({'ok': False, 'error': 'missing account/password/email'}), 400

    if op_send:
        send_ops = [op_send]
    elif mode == 'rebind':
        send_ops = ['custom_change_email', 'custom_change_bind_email',
                    'custom_rebind_email', 'custom_bind_email']
    else:
        send_ops = ['custom_bind_email']

    if op_confirm:
        confirm_ops = [op_confirm]
    else:
        confirm_ops = [
            'custom_bind_email_confirm', 'custom_verify_email',
            'custom_confirm_bind_email', 'custom_bind_email_verify',
            'custom_change_email_confirm', 'custom_change_bind_email_confirm',
        ]

    guid     = d.get('guid')
    session  = d.get('session')
    cookies  = d.get('cookies')

    # login if no cookies
    if not cookies:
        print(f"  \033[96m* BIND: login {account[:20]}\033[0m", flush=True)
        txt, cookies, err, _sid = _browser_login(account, password)
        if err:
            return jsonify({'ok': False, 'error': f'login_failed: {err}'}), 502
        try:
            lj = json.loads(txt or '{}')
        except Exception:
            return jsonify({'ok': False, 'error': 'login_body_parse',
                            'body': (txt or '')[:300]}), 502
        if lj.get('code') != 0:
            return jsonify({'ok': False, 'error': 'login_rejected', 'body': lj}), 400
        guid    = lj.get('guid')    or lj.get('data', {}).get('guid')
        session = lj.get('session') or lj.get('data', {}).get('session')

    # ── Phase 1: send code ────────────────────────────────────────────
    if email_code is None:
        base = {
            'account': '',
            'game_token': '',
            'email': email,
            'ntf': None,
            'country': country,
        }
        last_resp = None
        for op in send_ops:
            print(f"  \033[94m* SEND op={op}\033[0m", flush=True)
            res, err = _browser_op(op, base, cookies=cookies, target_url=target_url)
            if err:
                print(f"    \033[91m  err: {err}\033[0m", flush=True)
                continue
            print(f"    \033[96m  res: {(res or '')[:200]}\033[0m", flush=True)
            try:
                j = json.loads(res)
            except Exception:
                continue
            last_resp = j
            code = j.get('code')
            if code == 0:
                return jsonify({
                    'ok': True, 'stage': 'code_sent',
                    'guid': guid, 'session': session, 'cookies': cookies,
                    'op_used': op, 'response': j,
                    'next': 'call again with email_code + guid + session + cookies',
                })
            if code == 1036:
                return jsonify({
                    'ok': False, 'error': 'rate_limited',
                    'detail': 'Error_FailedTooMuch (1036) — wait ~24h or use a different email',
                    'op_used': op, 'response': j,
                    'guid': guid, 'session': session, 'cookies': cookies,
                }), 429
            msg = str(j.get('message', ''))
            if 'invalidop' in msg.lower() or 'invalid_param_op' in msg.lower():
                continue
            # op executed but rejected for another reason
            return jsonify({
                'ok': False, 'error': 'send_failed',
                'op_used': op, 'response': j,
                'guid': guid, 'session': session, 'cookies': cookies,
            }), 400
        return jsonify({
            'ok': False, 'error': 'no_working_send_op',
            'tried': send_ops, 'last_response': last_resp,
        }), 502

    # ── Phase 2: confirm code ─────────────────────────────────────────
    tried = []
    for op in confirm_ops:
        for code_key in ('code', 'email_code', 'token', 'verify_code'):
            tried.append(f'{op}[{code_key}]')
            params = {
                'account': '',
                'game_token': '',
                'email': email,
                'ntf': None,
                'country': country,
                code_key: str(email_code),
            }
            print(f"  \033[94m* CONFIRM op={op} key={code_key}\033[0m", flush=True)
            res, err = _browser_op(op, params, cookies=cookies, target_url=target_url)
            if err:
                print(f"    \033[91m  err: {err}\033[0m", flush=True)
                continue
            try:
                j = json.loads(res)
            except Exception:
                continue
            code_val = j.get('code')
            if code_val == 0:
                print(f"  \033[92m* BIND SUCCESS op={op} key={code_key}\033[0m", flush=True)
                return jsonify({
                    'ok': True, 'stage': 'bound',
                    'op_used': op, 'code_key': code_key,
                    'response': j,
                })
            print(f"    \033[96m  res: {(res or '')[:150]}\033[0m", flush=True)
            msg = str(j.get('message', '')).lower()
            if 'invalidop' in msg or 'invalid_param_op' in msg:
                break  # try next op
    return jsonify({
        'ok': False, 'error': 'no_working_confirm_op',
        'tried': tried,
        'hint': 'capture the confirm op in browser devtools and pass as op_confirm',
    }), 502

@app.route('/api/browser_op', methods=['POST'])
def api_browser_op():
    d = request.get_json(force=True) or {}
    if not d.get('op') or not d.get('params'):
        return jsonify({'ok': False, 'error': 'missing op/params'}), 400
    res, err = _browser_op(d['op'], d['params'],
                          cookies=d.get('cookies'),
                          target_url=d.get('target_url'))
    if err:
        return jsonify({'ok': False, 'error': err}), 500
    return Response(res or '', status=200, content_type='application/json')

@app.route('/api/capture_bind', methods=['POST'])
def api_capture_bind():
    d = request.get_json(force=True) or {}
    account  = d.get('account')
    password = d.get('password')
    email    = d.get('email', 'test@example.com')
    country  = d.get('country', 'in')
    if not account or not password:
        return jsonify({'ok': False, 'error': 'missing account/password'}), 400
    if not _HAS_BROWSER:
        return jsonify({'ok': False, 'error': 'browser_not_available'}), 502
    loop = _ensure_waf_loop()
    fut  = asyncio.run_coroutine_threadsafe(
        _async_capture_bind(account, password, email, country), loop)
    try:
        return jsonify(fut.result(timeout=180))
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/api/kill', methods=['POST'])
def api_kill():
    global _warm_queue, _warm_init
    old = _warm_queue
    _warm_queue = None
    _warm_init  = None
    if old is not None:
        async def _drain():
            try:
                while not old.empty():
                    try:
                        ctx, page, wid, uses = old.get_nowait()
                        try: await ctx.close()
                        except Exception: pass
                    except Exception:
                        break
            except Exception:
                pass
        try:
            asyncio.run_coroutine_threadsafe(_drain(), _ensure_waf_loop())
        except Exception:
            pass
    return jsonify({'ok': True})

@app.route('/api/status')
def api_status():
    return jsonify({
        'ok': True,
        'browser_available': _HAS_BROWSER,
        'warm_pool_ready': _warm_queue is not None,
        'warm_pool_size': _warm_queue.qsize() if _warm_queue else 0,
        'port': PORT,
    })

@app.route('/')
def page_root():
    return Response("hostserver running (login + bind only)", content_type='text/plain')

# ══════════════════════════════════════════════════════════════════════════
if __name__ == '__main__':
    print(f"  \033[92m* Server running on port {PORT}\033[0m")
    print(f"  \033[92m* Endpoints: /api/login /api/bind_email /api/browser_op /api/capture_bind\033[0m")
    app.run(host='0.0.0.0', port=PORT, threaded=True, use_reloader=False)
