#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# ═══════════════════════════════════════════════════════════════════════
# MLBB HEART BOOSTER — TELEGRAM BOT EDITION (MULTI-JOB SAFE)
#
# Admin ID default: 8621676055 (override with MLBB_ADMIN_IDS env)
# Per-job workers default: 60  (env MLBB_WORKERS)
# Global socket budget: 80    (env MLBB_GLOBAL_WORKERS)
#
# Two jobs running at once share the global budget — the gateway is never
# hit with more than GLOBAL_WORKERS concurrent logins, so no throttling.
# ═══════════════════════════════════════════════════════════════════════

import os, re, sys, json, time, socket, struct, zlib, random, threading, traceback
import urllib.request as urlreq
import urllib.parse   as urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from Crypto.Cipher import AES
import zstandard as zstd

# ───── CONFIG ─────────────────────────────────────────────────────────
BOT_TOKEN = os.environ.get("MLBB_BOT_TOKEN", "8857859353:AAG-FJ8iF8tlXaG829DJGyHViGVhBcCpLao")

DEFAULT_ADMIN_IDS = {8621676055}
ADMIN_IDS = set(DEFAULT_ADMIN_IDS)
for _x in os.environ.get("MLBB_ADMIN_IDS", "").split(","):
    _x = _x.strip()
    if _x.lstrip("-").isdigit():
        ADMIN_IDS.add(int(_x))

def _ei(key, default):
    try:    return int(os.environ.get(key, default))
    except Exception: return default

LOGIN_HOST     = os.environ.get("MLBB_LOGIN_HOST",     "login.ml.youngjoygame.com")
LOGIN_PORT     = _ei("MLBB_LOGIN_PORT",                 30021)
CLIENT_VERSION = os.environ.get("MLBB_CLIENT_VERSION", "2.2.23.12351.1")
CHANNEL        = os.environ.get("MLBB_CHANNEL",        "and_usa")
LANGUAGE       = os.environ.get("MLBB_LANG",           "en")
DEBUG_PROFILE  = os.environ.get("MLBB_DEBUG_PROFILE",  "0") == "1"

SCRIPT_DIR  = os.path.dirname(os.path.abspath(__file__))
DEVICE_FILE = os.path.join(SCRIPT_DIR, "clean.txt")
STATE_FILE  = os.path.join(SCRIPT_DIR, "bot_state.json")

TIMEOUT         = 3.0
ALBUM_TIMEOUT   = 1.5
MAX_HEARTS      = 500
WORKERS         = _ei("MLBB_WORKERS",        60)   # per-job worker threads
GLOBAL_WORKERS  = _ei("MLBB_GLOBAL_WORKERS", 80)   # across all active jobs
EDIT_THROTTLE   = 1.2
COOLDOWN_SEC    = 3 * 3600

# Global concurrency cap — every device login in any job must hold one slot.
GLOBAL_SEM = threading.Semaphore(GLOBAL_WORKERS)

AES_KEY = bytes.fromhex("f5a193d50ade553e9835595f5cd75ddd")
AES_IV  = b"\x00" * 16

# ───── STATE ──────────────────────────────────────────────────────────
STATE_LOCK = threading.Lock()
STATE = {
    "authorized_groups": [],
    "cooldowns":         {},
    "topic_locks":       {},
}

def load_state():
    try:
        if os.path.isfile(STATE_FILE):
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                s = json.load(f)
            if isinstance(s, dict):
                STATE["authorized_groups"] = [int(x) for x in s.get("authorized_groups", [])
                                              if str(x).lstrip("-").isdigit()]
                STATE["cooldowns"] = {str(k): float(v) for k, v in (s.get("cooldowns") or {}).items()}
                raw_topics = s.get("topic_locks") or {}
                STATE["topic_locks"] = {str(k): int(v) for k, v in raw_topics.items()
                                        if str(v).lstrip("-").isdigit()}
    except Exception as e:
        print(f"[!] state load failed: {e}")

def save_state():
    with STATE_LOCK:
        try:
            with open(STATE_FILE, "w", encoding="utf-8") as f:
                json.dump(STATE, f, indent=2)
        except Exception as e:
            print(f"[!] state save failed: {e}")

def is_admin(uid):  return uid in ADMIN_IDS

def is_group_authorized(chat_id):
    with STATE_LOCK:
        return chat_id in STATE["authorized_groups"]

def authorize_group(chat_id):
    with STATE_LOCK:
        if chat_id not in STATE["authorized_groups"]:
            STATE["authorized_groups"].append(chat_id)
    save_state()

def deauthorize_group(chat_id):
    with STATE_LOCK:
        if chat_id in STATE["authorized_groups"]:
            STATE["authorized_groups"].remove(chat_id)
    save_state()

def get_topic_lock(chat_id):
    with STATE_LOCK:
        return STATE["topic_locks"].get(str(chat_id))

def set_topic_lock(chat_id, thread_id):
    with STATE_LOCK:
        STATE["topic_locks"][str(chat_id)] = int(thread_id)
    save_state()

def clear_topic_lock(chat_id):
    with STATE_LOCK:
        STATE["topic_locks"].pop(str(chat_id), None)
    save_state()

def cooldown_remaining(user_id):
    with STATE_LOCK:
        ts = STATE["cooldowns"].get(str(user_id))
    if not ts: return 0
    return max(0, int(COOLDOWN_SEC - (time.time() - ts)))

def set_cooldown(user_id):
    with STATE_LOCK:
        STATE["cooldowns"][str(user_id)] = time.time()
    save_state()

def clear_cooldown(user_id):
    with STATE_LOCK:
        STATE["cooldowns"].pop(str(user_id), None)
    save_state()

def fmt_duration(sec):
    h = sec // 3600; m = (sec % 3600) // 60; s = sec % 60
    if h > 0: return f"{h}h {m}m"
    if m > 0: return f"{m}m {s}s"
    return f"{s}s"

# ───── SDP ────────────────────────────────────────────────────────────
def _vf(v):
    r = b""
    while v >= 0x80:
        r += bytes([(v & 0x7F) | 0x80]); v >>= 7
    return r + bytes([v & 0x7F])

def _vu(d, o):
    v = 0; s = 0; i = 0
    while True:
        b = d[o + i]; v |= (b & 0x7F) << s; i += 1
        if b < 0x80: break
        s += 7
    return v, o + i

def _enc_v(k, v):
    if k < 15:  tag, pre = k, b""
    else:       tag, pre = 15, _vf(k)
    if isinstance(v, bool):  return bytes([(0 << 4) | tag]) + pre + _vf(1 if v else 0)
    if isinstance(v, int):
        if v < 0: return bytes([(1 << 4) | tag]) + pre + _vf(-v)
        return bytes([(0 << 4) | tag]) + pre + _vf(v)
    if isinstance(v, float):
        p = struct.pack("<d", v); return bytes([(3 << 4) | tag]) + pre + _vf(len(p)) + p
    if isinstance(v, str):
        e = v.encode("utf-8");   return bytes([(4 << 4) | tag]) + pre + _vf(len(e)) + e
    if isinstance(v, bytes):     return bytes([(4 << 4) | tag]) + pre + _vf(len(v)) + v
    if isinstance(v, list):
        out = bytes([(5 << 4) | tag]) + pre + _vf(len(v))
        for it in v: out += _enc_v(0, it)
        return out
    if isinstance(v, dict):
        out = bytes([(7 << 4) | tag]) + pre
        for kk in sorted(v.keys()): out += _enc_v(kk, v[kk])
        return out + b"\x80"
    raise Exception("unsupported type: %s" % type(v).__name__)

def _enc(o):
    b = b"\x70"
    for k in sorted(o.keys()): b += _enc_v(k, o[k])
    return b + b"\x80"

def _dec_v(d, o):
    if o >= len(d): return None
    h = d[o]; t = h & 0xF; dt = h >> 4; o += 1
    if t == 15: t, o = _vu(d, o)
    if dt == 0:
        v, o = _vu(d, o); return t, v, o
    if dt == 1:
        v, o = _vu(d, o); return t, -v, o
    if dt == 2:
        n, o = _vu(d, o); return t, struct.unpack("<f", d[o:o+4])[0], o + n
    if dt == 3:
        n, o = _vu(d, o); return t, struct.unpack("<d", d[o:o+8])[0], o + n
    if dt == 4:
        ln, o = _vu(d, o)
        try: v = d[o:o+ln].decode("utf-8")
        except Exception: v = d[o:o+ln]
        return t, v, o + ln
    if dt == 5:
        ln, o = _vu(d, o); arr = []
        for _ in range(ln):
            r = _dec_v(d, o)
            if r is None: break
            _, v, o = r; arr.append(v)
        return t, arr, o
    if dt == 6:
        ln, o = _vu(d, o); mp = {}
        for _ in range(ln):
            r1 = _dec_v(d, o); _, k1, o = r1
            r2 = _dec_v(d, o); _, v1, o = r2
            mp[k1] = v1
        return t, mp, o
    if dt == 7:
        sub = {}
        while o < len(d):
            r = _dec_v(d, o)
            if r is None: break
            kk, vv, o = r
            if vv == "__END__": break
            sub[kk] = vv
        return t, sub, o
    if dt == 8:
        return t, "__END__", o
    return None

def _dec(d, o=0):
    out = {}
    if o < len(d) and (d[o] >> 4) == 7: o += 1
    while o < len(d):
        r = _dec_v(d, o)
        if r is None: break
        k, v, o = r
        if v == "__END__": break
        out[k] = v
    return out

# ───── SOCKET ─────────────────────────────────────────────────────────
def _tune(s):
    try:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except Exception:
        pass

def _sock_open(host, port, timeout=TIMEOUT):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect((host, port))
    _tune(s)
    return s

def _send(s, seq, pid, body):
    if isinstance(body, dict):
        body = _enc(body)
    elif not isinstance(body, bytes):
        raise TypeError(f"_send body must be dict or bytes, got {type(body).__name__}")
    inner = _enc({0: pid, 1: seq, 5: body})
    z = zstd.compress(inner)
    flg = (len(z) + 4) | (16 << 24)
    s.send(flg.to_bytes(4, "big") + z)
    return seq + 1

def _recv(s, buf):
    while len(buf) < 4:
        try: d = s.recv(8192)
        except socket.timeout: return -1, None, buf
        except Exception: return None, None, buf
        if not d: return None, None, buf
        buf += d
    flg = int.from_bytes(buf[:4], "big")
    sz = flg & 0xFFFFFF; ct = flg >> 24
    while len(buf) < sz:
        try: d = s.recv(8192)
        except socket.timeout: return -1, None, buf
        except Exception: return None, None, buf
        if not d: return None, None, buf
        buf += d
    data = buf[4:sz]; buf = buf[sz:]
    try:
        if ct == 1: data = zlib.decompress(data)
        elif ct == 16: data = zstd.decompress(data)
        elif ct in (2, 3, 18):
            ci = AES.new(AES_KEY, AES.MODE_CBC, iv=AES_IV)
            de = ci.decrypt(data[:-1] if len(data) % 16 != 0 else data)
            data = de.rstrip(b"\x00")
            if ct == 3: data = zlib.decompress(data)
            elif ct == 18: data = zstd.decompress(data)
    except Exception:
        return None, None, buf
    top = _dec(data)
    pid = top.get(0)
    if pid is None: return None, None, buf
    raw = top.get(6) or top.get(5)
    if not isinstance(raw, bytes): return pid, None, buf
    return pid, _dec(raw), buf

def _login_seq(device_id):
    parts = device_id.split("_")
    im = ai = ad = ""
    if len(parts) >= 2:
        d1 = parts[1]
        if len(parts) >= 3 and len(d1) < 32: d1 = d1 + "_" + parts[2]
        if len(d1) >= 32:
            im = d1[:32]
            if len(d1) >= 48:
                ai = d1[32:48]
                ad = d1[48:] if len(d1) > 48 else ""
        else: im = d1
    else: im = device_id

    try: s = _sock_open(LOGIN_HOST, LOGIN_PORT)
    except Exception: return None
    buf = b""
    lp = _enc({0: device_id,
               1: f"gps_adid={ad}&android_id={ai}&device_unique_id={im}",
               2: CLIENT_VERSION, 3: CHANNEL, 4: LANGUAGE})
    _send(s, 1, 1, lp)
    pid, res, buf = _recv(s, buf)
    if pid != 2 or not res:
        s.close(); return None
    acc = res.get(0); sk = res[1]; zr = res.get(2)
    if isinstance(zr, list) and zr:
        zi = zr[0] if not isinstance(zr[0], dict) else zr[0].get(0, 0)
    elif isinstance(zr, dict): zi = zr.get(0, 0)
    else: zi = zr
    _send(s, 2, 5, {0: acc, 1: sk, 2: CLIENT_VERSION, 5: zi, 6: CHANNEL})
    pid, res, buf = _recv(s, buf)
    if pid != 6 or not res:
        s.close(); return None
    try: gh, gp = str(res[1]).split(":")
    except Exception: s.close(); return None
    s.close()
    try:
        s = _sock_open(gh, int(gp))
    except Exception: return None
    buf = b""
    _send(s, 1, 10001, {0: acc, 1: sk, 2: zi, 4: CLIENT_VERSION, 13: CHANNEL, 15: device_id})
    _send(s, 2, 10101, {0: 0, 2: 2})
    for _ in range(20):
        pid, res, buf = _recv(s, buf)
        if pid is None: s.close(); return None
        if pid == -1: continue
        if pid in (10002, 20001): break
    return {"s": s, "buf": buf, "seq": 3, "acc": acc, "sk": sk, "zi": zi}

def _recv_until(s, buf, target, tries=3, timeout=None):
    old = None
    if timeout is not None:
        try: old = s.gettimeout(); s.settimeout(timeout)
        except Exception: pass
    try:
        for _ in range(tries):
            pid, res, buf = _recv(s, buf)
            if pid is None: return None, None, buf
            if pid == -1: continue
            if pid == target: return pid, res, buf
        return None, None, buf
    finally:
        if old is not None:
            try: s.settimeout(old)
            except Exception: pass

# ───── Actions ────────────────────────────────────────────────────────
def _act_profile(s, seq, buf, rid, zid):
    seq = _send(s, seq, 10143, {0: int(rid), 1: int(zid)})
    pid, res, buf = _recv_until(s, buf, 10144, 8)
    return pid, res, seq, buf

def _act_heart_profile(s, seq, buf, rid, zid):
    seq = _send(s, seq, 42207, {0: {0: int(zid), 1: int(rid)}})
    pid, res, buf = _recv_until(s, buf, 42208, 3)
    return (pid is not None), seq, buf

def _act_heart_album(s, seq, buf, rid, zid, photo_id):
    seq = _send(s, seq, 42015, {0: {0: int(zid), 1: int(rid)}, 1: 1, 2: int(photo_id)})
    pid, res, buf = _recv_until(s, buf, 42016, 3)
    return (pid is not None), seq, buf

# ───── Parsing ────────────────────────────────────────────────────────
_RANK_TABLE = [
    (0,4,"Warrior III"),(5,9,"Warrior II"),(10,14,"Warrior I"),
    (15,19,"Elite IV"),(20,24,"Elite III"),(25,29,"Elite II"),(30,34,"Elite I"),
    (35,39,"Master IV"),(40,44,"Master III"),(45,49,"Master II"),(50,54,"Master I"),
    (55,59,"GM IV"),(60,64,"GM III"),(65,69,"GM II"),(70,74,"GM I"),
    (75,81,"Epic IV"),(82,88,"Epic III"),(89,95,"Epic II"),(96,107,"Epic I"),
    (108,114,"Legend IV"),(115,121,"Legend III"),(122,128,"Legend II"),(129,135,"Legend I"),
]
def _rank(p):
    try: p = int(p)
    except Exception: return "?"
    for a, b, name in _RANK_TABLE:
        if a <= p <= b: return name
    if 136 <= p <= 160: return f"Mythic {p-135}"
    if 161 <= p <= 195: return f"Mythical Honor {p-135}"
    if 196 <= p <= 235: return f"Mythical Glory {p-157}"
    if p >= 236: return f"Mythical Immortal {p-157}"
    return "?"

def _album_photo_ids(res):
    node = res.get(92)
    if not isinstance(node, list): return []
    ids, seen = [], set()
    for item in node:
        if isinstance(item, dict):
            v = item.get(0)
            if isinstance(v, int) and v > 0 and v not in seen:
                seen.add(v); ids.append(v)
    return ids

def _parse_profile(res):
    if not isinstance(res, dict): return None, f"payload is {type(res).__name__}"
    if 0 not in res: return None, "no field 0"
    rank_pts = res.get(9)
    hr = res.get(95)
    if isinstance(hr, dict): hr_pts = hr.get(0) or hr.get(1)
    elif isinstance(hr, int): hr_pts = hr
    else: hr_pts = None
    return {
        "nickname"  : res.get(2, "?"),
        "player_id" : res.get(0, "?"),
        "server"    : res.get(1, "?"),
        "level"     : res.get(3, "?"),
        "rank"      : _rank(rank_pts) if rank_pts is not None else "?",
        "high_rank" : _rank(hr_pts)   if hr_pts   is not None else "?",
        "skins"     : res.get(83, 0),
        "heroes"    : res.get(4, 0),
        "matches"   : res.get(22, 0),
        "album_ids" : _album_photo_ids(res),
    }, None

def _dump_payload(tag, pid, res):
    print(f"[{tag}] pid={pid} type={type(res).__name__}")
    if not isinstance(res, dict):
        print(f"[{tag}] {repr(res)[:200]}"); return
    for k in sorted(res.keys()):
        print(f"[{tag}]  key={k} type={type(res[k]).__name__} val={repr(res[k])[:200]}")

def fetch_profile(device_id, target_id, target_zone):
    # acquire global slot
    GLOBAL_SEM.acquire()
    try:
        sess = _login_seq(device_id)
        if not sess: return None, "login failed"
        try:
            pid, res, _, _ = _act_profile(sess["s"], sess["seq"], sess["buf"],
                                          target_id, target_zone)
            if DEBUG_PROFILE: _dump_payload("PROFILE", pid, res)
            if pid is None: return None, "no reply to 10143"
            info, perr = _parse_profile(res)
            if not info: return None, f"parse: {perr}"
            if str(info.get("player_id")) != str(target_id):
                return None, f"id mismatch (got {info.get('player_id')})"
            if str(info.get("server")) != str(target_zone):
                return None, f"zone mismatch (got {info.get('server')})"
            return info, None
        except Exception as e:
            return None, f"{type(e).__name__}: {e}"
        finally:
            try: sess["s"].close()
            except Exception: pass
    finally:
        GLOBAL_SEM.release()

# ───── Device pool ────────────────────────────────────────────────────
_DEV_RE = re.compile(r"(?:and_|ios_)[A-Za-z0-9_\-]+")
DEVICE_POOL = []
DEVICE_POOL_LOCK = threading.Lock()

def load_device_pool():
    global DEVICE_POOL
    if not os.path.isfile(DEVICE_FILE):
        print(f"[!] {DEVICE_FILE} not found"); return
    try:
        with open(DEVICE_FILE, "r", encoding="utf-8", errors="ignore") as f:
            text = f.read()
    except Exception as e:
        print(f"[!] cannot read: {e}"); return
    seen, pool = set(), []
    for tok in _DEV_RE.findall(text):
        tok = tok.rstrip(".,;:!?\"'")
        k = tok.lower()
        if k in seen: continue
        seen.add(k); pool.append(tok)
    with DEVICE_POOL_LOCK:
        DEVICE_POOL = pool
    print(f"[OK] device pool: {len(pool)}")

def pool_snapshot(shuffle=True):
    with DEVICE_POOL_LOCK:
        p = list(DEVICE_POOL)
    if shuffle:
        random.shuffle(p)
    return p

# ───── Telegram ───────────────────────────────────────────────────────
def _tg(method, **params):
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/{method}"
    data = urlparse.urlencode(params).encode()
    try:
        r = urlreq.urlopen(urlreq.Request(url, data=data), timeout=40)
        return json.loads(r.read())
    except Exception as e:
        return {"ok": False, "error": str(e)}

def tg_send_message(chat_id, text, thread_id=None):
    p = {"chat_id": chat_id, "text": text, "parse_mode": "HTML",
         "disable_web_page_preview": "true"}
    if thread_id is not None:
        p["message_thread_id"] = int(thread_id)
    return _tg("sendMessage", **p)

def tg_edit_text(chat_id, msg_id, text):
    return _tg("editMessageText", chat_id=chat_id, message_id=msg_id,
               text=text, parse_mode="HTML", disable_web_page_preview="true")

def _esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))

# ───── Captions ───────────────────────────────────────────────────────
def _build_caption(info, mode, sent, requested, done, elapsed):
    if mode == "ALBUM":
        icon, label, header = "❤️", "Album Hearts Sent", "Album Heart"
    else:
        icon, label, header = "👍", "Profile Likes Sent", "Profile Heart"
    shown = min(sent, requested)
    if done:
        return "\n".join([
            f"✅ <b>Bulk {header} Process Done!</b>",
            "",
            f"👤 <b>Target UID:</b> <code>{info['player_id']}</code>",
            f"🌐 <b>Zone ID:</b> <code>{info['server']}</code>",
            f"{icon} <b>{label}:</b> {shown}/{requested}",
            f"⏱ <b>Took:</b> {elapsed:.1f}s",
        ])
    return "\n".join([
        f"⏳ <b>Bulk {header} Process</b>",
        "",
        f"👤 <b>Target UID:</b> <code>{info['player_id']}</code>",
        f"🌐 <b>Zone ID:</b> <code>{info['server']}</code>",
        f"📊 <b>Level</b> {info['level']}   🏆 <b>{info['rank']}</b>",
        f"{icon} <b>{label}:</b> {shown}/{requested}",
        f"⏱ Elapsed: {int(elapsed)}s",
    ])

# ───── Job runner ─────────────────────────────────────────────────────
def _run_heart_job(chat_id, thread_id, info, mode, requested, worker_fn):
    pool = pool_snapshot(shuffle=True)
    if not pool:
        tg_send_message(chat_id, "❌ Device pool is empty.", thread_id)
        return

    stats = {"sent": 0, "fail": 0, "in_flight": 0}
    lock  = threading.Lock()
    edit_lock = threading.Lock()
    stop  = threading.Event()
    start = time.time()
    last_edit = [0.0]

    initial = _build_caption(info, mode, 0, requested, False, 0)
    sent_msg = tg_send_message(chat_id, initial, thread_id)
    if not sent_msg.get("ok"):
        tg_send_message(chat_id, f"⚠ Could not post card: {sent_msg.get('error')}", thread_id)
        return
    msg_id = sent_msg["result"]["message_id"]

    def push_progress(force=False, done=False):
        with edit_lock:
            now = time.time()
            if not force and now - last_edit[0] < EDIT_THROTTLE:
                return
            last_edit[0] = now
        cap = _build_caption(info, mode, stats["sent"], requested, done, now - start)
        tg_edit_text(chat_id, msg_id, cap)

    def worker(device_id):
        # atomic slot reservation for THIS job
        with lock:
            if stats["sent"] + stats["in_flight"] >= requested:
                return
            stats["in_flight"] += 1

        ok = False
        # GLOBAL_SEM is acquired inside _login_seq path — but only after we
        # bump this job's in_flight so the reservation is honest.
        try:
            GLOBAL_SEM.acquire()
            try:
                sess = _login_seq(device_id)
                if sess:
                    try:
                        worker_fn(sess, info["player_id"], info["server"])
                        ok = True
                    finally:
                        try: sess["s"].close()
                        except Exception: pass
            finally:
                GLOBAL_SEM.release()
        except Exception:
            ok = False

        with lock:
            stats["in_flight"] -= 1
            if ok:
                stats["sent"] += 1
                if stats["sent"] >= requested:
                    stop.set()
            else:
                stats["fail"] += 1
        push_progress()

    ex = ThreadPoolExecutor(max_workers=WORKERS)
    try:
        futures = [ex.submit(worker, d) for d in pool]
        for f in as_completed(futures):
            if stop.is_set():
                for x in futures:
                    x.cancel()
                break
            try: f.result()
            except Exception: pass
    except KeyboardInterrupt:
        stop.set()
        ex.shutdown(wait=False, cancel_futures=True)
    else:
        ex.shutdown(wait=False, cancel_futures=True)

    push_progress(force=True, done=True)

def job_profile_hearts(chat_id, thread_id, info, requested):
    def wf(sess, rid, zid):
        _act_heart_profile(sess["s"], sess["seq"], sess["buf"], rid, zid)
    _run_heart_job(chat_id, thread_id, info, "PROFILE", requested, wf)

def job_album_hearts(chat_id, thread_id, info, requested, photo_ids):
    def wf(sess, rid, zid):
        pid = random.choice(photo_ids)
        _act_heart_album(sess["s"], sess["seq"], sess["buf"], rid, zid, pid)
    _run_heart_job(chat_id, thread_id, info, "ALBUM", requested, wf)

# ───── User handlers ──────────────────────────────────────────────────
HELP_TEXT = (
    "<b>MLBB HEART BOOSTER</b>\n"
    "━━━━━━━━━━━━━━━━━━━━━\n"
    "👍 <b>Profile Hearts</b>\n"
    "   <code>/paheart &lt;id&gt; &lt;zone&gt; [count]</code>\n\n"
    "❤️ <b>Album Hearts</b>\n"
    "   <code>/paheartalbum &lt;id&gt; &lt;zone&gt; [count]</code>\n\n"
    "   count optional — omit to use full pool (max 500)\n\n"
    "⏱ <b>Cooldown:</b> 3 hours per user\n\n"
    "📊 <code>/cooldown</code>  check your remaining wait\n"
    "❓ <code>/help</code>      this message"
)

def cmd_help(chat_id, thread_id):
    tg_send_message(chat_id, HELP_TEXT, thread_id)

def cmd_cooldown(chat_id, thread_id, user_id):
    rem = cooldown_remaining(user_id)
    if rem <= 0:
        tg_send_message(chat_id, "✅ <b>No cooldown.</b> You can use the bot now.", thread_id)
    else:
        tg_send_message(chat_id,
            f"⏱ <b>Cooldown active</b>\nRemaining: <b>{fmt_duration(rem)}</b>",
            thread_id)

def _parse_heart_args(chat_id, thread_id, args):
    if len(args) not in (2, 3):
        tg_send_message(chat_id,
            "Usage: <code>&lt;cmd&gt; &lt;id&gt; &lt;zone&gt; [count]</code>", thread_id)
        return None
    tid, tz = args[0], args[1]
    if not (tid.isdigit() and tz.isdigit()):
        tg_send_message(chat_id, "❌ id and zone must be numbers.", thread_id)
        return None

    pool = pool_snapshot(shuffle=False)
    if not pool:
        tg_send_message(chat_id, "❌ Device pool empty.", thread_id)
        return None

    if len(args) == 3:
        cnt = args[2]
        if not cnt.isdigit():
            tg_send_message(chat_id, "❌ count must be a number.", thread_id)
            return None
        count = max(1, min(MAX_HEARTS, int(cnt)))
    else:
        count = min(MAX_HEARTS, len(pool))

    if count > len(pool):
        tg_send_message(chat_id, f"⚠ Requested {count} but pool has {len(pool)}. Capping.", thread_id)
        count = len(pool)
    return tid, tz, count

def cmd_paheart(chat_id, thread_id, user_id, args):
    rem = cooldown_remaining(user_id)
    if rem > 0:
        tg_send_message(chat_id,
            f"⏱ <b>Cooldown active</b>\nPlease wait <b>{fmt_duration(rem)}</b> before using again.",
            thread_id)
        return
    parsed = _parse_heart_args(chat_id, thread_id, args)
    if not parsed: return
    tid, tz, count = parsed
    probe = pool_snapshot(shuffle=False)[0]
    info, err = fetch_profile(probe, tid, tz)
    if err or not info:
        tg_send_message(chat_id,
            f"❌ Cannot verify target <code>{tid}</code>/<code>{tz}</code>\n"
            f"<i>{_esc(err)}</i>", thread_id)
        return
    set_cooldown(user_id)
    threading.Thread(target=job_profile_hearts,
                     args=(chat_id, thread_id, info, count), daemon=True).start()

def cmd_paheartalbum(chat_id, thread_id, user_id, args):
    rem = cooldown_remaining(user_id)
    if rem > 0:
        tg_send_message(chat_id,
            f"⏱ <b>Cooldown active</b>\nPlease wait <b>{fmt_duration(rem)}</b> before using again.",
            thread_id)
        return
    parsed = _parse_heart_args(chat_id, thread_id, args)
    if not parsed: return
    tid, tz, count = parsed
    probe = pool_snapshot(shuffle=False)[0]
    info, err = fetch_profile(probe, tid, tz)
    if err or not info:
        tg_send_message(chat_id,
            f"❌ Cannot verify target <code>{tid}</code>/<code>{tz}</code>\n"
            f"<i>{_esc(err)}</i>", thread_id)
        return

    photo_ids = info.get("album_ids") or []
    if not photo_ids:
        set_cooldown(user_id)
        tg_send_message(chat_id,
            f"⚠ <b>No album photos</b>\n"
            f"👤 <b>Target UID:</b> <code>{info['player_id']}</code>\n"
            f"🌐 <b>Zone ID:</b> <code>{info['server']}</code>\n"
            f"<i>this target has no album photo — nothing to like.</i>",
            thread_id)
        return

    set_cooldown(user_id)
    threading.Thread(target=job_album_hearts,
                     args=(chat_id, thread_id, info, count, photo_ids),
                     daemon=True).start()

# ───── Admin handlers ─────────────────────────────────────────────────
def cmd_authorize(chat_id, thread_id, user_id, chat_type):
    if not is_admin(user_id): return
    if chat_type == "private":
        tg_send_message(chat_id, "⚠ /authorize must be sent inside a group.", thread_id); return
    authorize_group(chat_id)
    tg_send_message(chat_id, f"✅ <b>Group authorized</b>\nID: <code>{chat_id}</code>", thread_id)

def cmd_deauthorize(chat_id, thread_id, user_id, chat_type):
    if not is_admin(user_id): return
    if chat_type == "private":
        tg_send_message(chat_id, "⚠ /deauthorize must be sent inside a group.", thread_id); return
    deauthorize_group(chat_id)
    tg_send_message(chat_id, f"🚫 <b>Group deauthorized</b>\nID: <code>{chat_id}</code>", thread_id)

def cmd_authorized(chat_id, thread_id, user_id):
    if not is_admin(user_id): return
    with STATE_LOCK:
        groups = list(STATE["authorized_groups"])
    if not groups:
        tg_send_message(chat_id, "📋 No authorized groups yet.", thread_id); return
    body = "\n".join(f"  • <code>{g}</code>" for g in groups)
    tg_send_message(chat_id, f"📋 <b>Authorized groups ({len(groups)})</b>\n{body}", thread_id)

def cmd_settopic(chat_id, thread_id, user_id, chat_type):
    if not is_admin(user_id): return
    if chat_type == "private":
        tg_send_message(chat_id, "⚠ /settopic must be sent inside a group topic.", thread_id); return
    if thread_id is None:
        tg_send_message(chat_id,
            "⚠ No topic id on this message.\nRun /settopic inside the target topic.", thread_id)
        return
    set_topic_lock(chat_id, thread_id)
    tg_send_message(chat_id,
        f"✅ <b>Topic locked</b>\nChat: <code>{chat_id}</code>  Thread: <code>{thread_id}</code>",
        thread_id)

def cmd_cleartopic(chat_id, thread_id, user_id):
    if not is_admin(user_id): return
    clear_topic_lock(chat_id)
    tg_send_message(chat_id, "🔓 <b>Topic lock cleared</b>", thread_id)

def cmd_topics(chat_id, thread_id, user_id):
    if not is_admin(user_id): return
    with STATE_LOCK:
        locks = dict(STATE["topic_locks"])
    if not locks:
        tg_send_message(chat_id, "📋 No topic locks set.", thread_id); return
    body = "\n".join(f"  • chat <code>{k}</code> → thread <code>{v}</code>" for k, v in locks.items())
    tg_send_message(chat_id, f"📋 <b>Topic locks ({len(locks)})</b>\n{body}", thread_id)

def cmd_resetcooldown(chat_id, thread_id, user_id, args):
    if not is_admin(user_id): return
    if not args or not args[0].lstrip("-").isdigit():
        tg_send_message(chat_id, "Usage: <code>/resetcooldown &lt;user_id&gt;</code>", thread_id); return
    target = int(args[0])
    clear_cooldown(target)
    tg_send_message(chat_id, f"✅ Cooldown cleared for <code>{target}</code>", thread_id)

def cmd_state(chat_id, thread_id, user_id):
    if not is_admin(user_id): return
    with STATE_LOCK:
        groups = list(STATE["authorized_groups"])
        cds    = dict(STATE["cooldowns"])
        locks  = dict(STATE["topic_locks"])
    active = [k for k, v in cds.items() if time.time() - v < COOLDOWN_SEC]
    txt = (
        "<b>BOT STATE</b>\n"
        f"👥 Authorized groups: <b>{len(groups)}</b>\n"
        f"⏱ Active cooldowns: <b>{len(active)}</b>\n"
        f"🧵 Topic locks: <b>{len(locks)}</b>\n"
        f"📦 Device pool: <b>{len(pool_snapshot(shuffle=False))}</b>\n"
        f"⚙ Per-job workers: <b>{WORKERS}</b>   Global budget: <b>{GLOBAL_WORKERS}</b>"
    )
    tg_send_message(chat_id, txt, thread_id)

# ───── Dispatch ───────────────────────────────────────────────────────
_BOOSTER_CMDS = {"/paheart", "/palike", "/paheartalbum", "/palikealbum"}
_ADMIN_CMDS   = {"/authorize", "/deauthorize", "/authorized",
                 "/settopic", "/cleartopic", "/topics",
                 "/resetcooldown", "/state"}

def _dispatch(update):
    msg = update.get("message") or update.get("edited_message")
    if not msg: return
    chat = msg["chat"]
    chat_id   = chat["id"]
    chat_type = chat.get("type", "private")
    user_id   = msg.get("from", {}).get("id")
    thread_id = msg.get("message_thread_id")
    text = msg.get("text", "")
    if not text.startswith("/"): return

    parts = text.strip().split()
    cmd   = parts[0].lower().split("@")[0]
    args  = parts[1:]

    admin_flag = is_admin(user_id)
    authorized = True if chat_type == "private" else is_group_authorized(chat_id)

    if chat_type != "private" and not admin_flag:
        lock = get_topic_lock(chat_id)
        if lock is not None:
            incoming = thread_id if thread_id is not None else 1
            if incoming != lock:
                return

    try:
        if cmd in _ADMIN_CMDS:
            if   cmd == "/authorize":     cmd_authorize(chat_id, thread_id, user_id, chat_type)
            elif cmd == "/deauthorize":   cmd_deauthorize(chat_id, thread_id, user_id, chat_type)
            elif cmd == "/authorized":    cmd_authorized(chat_id, thread_id, user_id)
            elif cmd == "/settopic":      cmd_settopic(chat_id, thread_id, user_id, chat_type)
            elif cmd == "/cleartopic":    cmd_cleartopic(chat_id, thread_id, user_id)
            elif cmd == "/topics":        cmd_topics(chat_id, thread_id, user_id)
            elif cmd == "/resetcooldown": cmd_resetcooldown(chat_id, thread_id, user_id, args)
            elif cmd == "/state":         cmd_state(chat_id, thread_id, user_id)
            return

        if cmd in _BOOSTER_CMDS:
            if not authorized: return
            if   cmd in ("/paheart", "/palike"):           cmd_paheart(chat_id, thread_id, user_id, args)
            elif cmd in ("/paheartalbum", "/palikealbum"): cmd_paheartalbum(chat_id, thread_id, user_id, args)
            return

        if not authorized: return

        if   cmd in ("/start", "/help"): cmd_help(chat_id, thread_id)
        elif cmd == "/cooldown":         cmd_cooldown(chat_id, thread_id, user_id)
        else:
            tg_send_message(chat_id, "Unknown command. Try /help", thread_id)
    except Exception as e:
        tb = traceback.format_exc()
        print(f"[DISPATCH ERROR] {cmd} {args}\n{tb}")
        if authorized or admin_flag:
            brief = tb.strip().splitlines()[-3:]
            tg_send_message(chat_id,
                f"⚠ <b>Internal error</b>\n"
                f"<code>{_esc(type(e).__name__)}: {_esc(e)}</code>\n"
                f"<pre>{_esc(chr(10).join(brief))}</pre>",
                thread_id)

def poll_loop():
    offset = None
    while True:
        try:
            kw = {"timeout": 30}
            if offset is not None: kw["offset"] = offset
            r = _tg("getUpdates", **kw)
            if r.get("ok"):
                for upd in r["result"]:
                    offset = upd["update_id"] + 1
                    threading.Thread(target=_dispatch, args=(upd,), daemon=True).start()
        except KeyboardInterrupt:
            break
        except Exception:
            time.sleep(4)

# ───── Main ───────────────────────────────────────────────────────────
def main():
    print("═══ MLBB HEART BOOSTER BOT (MULTI-JOB SAFE) ═══")
    if BOT_TOKEN.startswith("PASTE_"):
        print("[!] set MLBB_BOT_TOKEN"); return
    print(f"[cfg] admins: {sorted(ADMIN_IDS)}")
    print(f"[cfg] host={LOGIN_HOST}:{LOGIN_PORT}  ver={CLIENT_VERSION}  ch={CHANNEL}")
    print(f"[cfg] per-job workers={WORKERS}  global budget={GLOBAL_WORKERS}  cooldown={COOLDOWN_SEC}s")
    print(f"[cfg] debug={'ON' if DEBUG_PROFILE else 'OFF'}")
    load_state()
    load_device_pool()
    pool = pool_snapshot(shuffle=False)
    if not pool: print("[!] pool empty")
    else:        print(f"[OK] {len(pool)} device ids ready")
    with STATE_LOCK:
        print(f"[OK] authorized groups: {len(STATE['authorized_groups'])}")
        print(f"[OK] topic locks: {len(STATE['topic_locks'])}")
    print("[OK] bot online")
    poll_loop()

if __name__ == "__main__":
    try: main()
    except KeyboardInterrupt:
        print("\nbye")