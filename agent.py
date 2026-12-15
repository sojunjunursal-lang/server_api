#!/usr/bin/env python3
"""
Website AI Agent — Telegram + Ollama (qwen2.5:7b) + GitHub + Playwright
Boss Shin / VPS watcher

ENV (required — huwag i-hardcode):
  TELEGRAM_BOT_TOKEN, TELEGRAM_ALLOWED_IDS, GITHUB_TOKEN, GITHUB_REPO,
  SITE_URL, REPO_PATH

Optional:
  OLLAMA_URL, OLLAMA_MODEL, VERCEL_TOKEN, VERCEL_PROJECT_ID, VERCEL_TEAM_ID,
  HEALTH_INTERVAL_SEC, GIT_BRANCH, AGENT_NAME

Vercel auto-redeploy on git push. Agent kumukuha ng bagong URL via API
(/url command o after push).
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import subprocess
import sys
import time
import traceback
import zipfile
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

try:
    import httpx
except ImportError:
    print("pip install httpx")
    sys.exit(1)

try:
    from telegram import Update, InputFile
    from telegram.ext import (
        Application,
        CommandHandler,
        MessageHandler,
        ContextTypes,
        filters,
    )
except ImportError:
    print("pip install python-telegram-bot==21.6")
    sys.exit(1)

try:
    from playwright.async_api import async_playwright
    HAS_PW = True
except ImportError:
    HAS_PW = False


def env(key: str, default: str = "") -> str:
    return (os.environ.get(key) or default).strip()


# ── HARDCODED (VPS Telegram bot — private host). Env optional override. ──
TELEGRAM_BOT_TOKEN = env(
    "TELEGRAM_BOT_TOKEN",
    "9096160360:AAEq9Nd3TXmlyClvkhE7gyop36LF5hv4rn4",
)
# LOCKED — Boss Shin only. Walang ibang ID, kahit may env.
OWNER_TG_ID = 8621676055
ALLOWED_IDS = {OWNER_TG_ID}
GITHUB_TOKEN = env("GITHUB_TOKEN", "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")
VERCEL_TOKEN = env("VERCEL_TOKEN", "vcp_8bs0mirZlkP4p3go62RyYuK9CM2hRGWMr1RlfhrR3gGxRNWLab2Ytxxx")
GIT_BRANCH = env("GIT_BRANCH", "main")

# LOCKED — website repo only (NEVER server_api). Agent file may live elsewhere.
GITHUB_REPO = "sojunjunursal-lang/vercel-upass"

# IRON LOCK — website only. Walang env override papuntang server_api.
# HARD path — change ONLY this string if clone is elsewhere (must contain vercel-upass in path)
_VERCEL_UPASS_DIR = "/data/home/vercel-upass"

def _is_server_api_dir(path: Path) -> bool:
    s = str(path).lower()
    name = path.name.lower()
    if name in ("server_api", "server-api"):
        return True
    if "server_api" in s and "vercel-upass" not in s:
        return True
    # fingerprint: host tools without website frontend
    if (path / "hostserver.py").exists() and not (path / "index.html").exists() and not (path / "api").is_dir():
        return True
    if (path / "tunnel_5557.sh").exists() or (path / "gunicorn_5556.py").exists():
        return True
    return False

def _is_vercel_upass_dir(path: Path) -> bool:
    if not path.is_dir():
        return False
    if _is_server_api_dir(path):
        return False
    # website signals
    if (path / "index.html").exists() or (path / "api").is_dir() or (path / "public").is_dir():
        return True
    if "vercel-upass" in str(path).lower() and (path / ".git").exists():
        return True
    return False

def _resolve_vercel_upass_path() -> Path:
    preferred = Path(_VERCEL_UPASS_DIR).expanduser().resolve()
    if _is_vercel_upass_dir(preferred):
        return preferred
    # scan a few safe locations — never pick server_api
    for c in (
        preferred,
        Path("/data/home/vercel-upass"),
        Path.home() / "vercel-upass",
        Path("/home/sysadmin/vercel-upass"),
        Path("/root/vercel-upass"),
    ):
        path = c.expanduser().resolve()
        if _is_vercel_upass_dir(path):
            return path
    # last resort: return preferred even if empty (cmd_files will scream)
    return preferred

REPO_PATH = _resolve_vercel_upass_path()
SITE_URL = env("SITE_URL", "https://webbase2.vercel.app")

# ── Live secrets store (Mongo) — set via Telegram, no edit agent.py ─────────
MONGODB_URI = env(
    "MONGODB_URI",
    "mongodb://mongo:zTzhwwoJpJTPyIDKACvdacScCruXLpCF@hayabusa.proxy.rlwy.net:58149/railway",
)
SECRETS_COLL = "agent_secrets"

# runtime config (mutable) — loaded from DB on start + /reload_secrets
CONFIG: dict[str, str] = {
    "GITHUB_TOKEN": GITHUB_TOKEN,
    "VERCEL_TOKEN": env("VERCEL_TOKEN", "vcp_8bs0mirZlkP4p3go62RyYuK9CM2hRGWMr1RlfhrR3gGxRNWLab2Ytxxx"),
    "SITE_URL": SITE_URL,
    "GIT_BRANCH": env("GIT_BRANCH", "main"),
}

def _mongo_client():
    try:
        from pymongo import MongoClient
    except ImportError:
        raise RuntimeError("pip install pymongo")
    return MongoClient(MONGODB_URI, serverSelectionTimeoutMS=8000)


def load_secrets_from_db() -> str:
    """Load key/values from Mongo → CONFIG + globals used by git/vercel."""
    global GITHUB_TOKEN, VERCEL_TOKEN, SITE_URL, GIT_BRANCH
    try:
        client = _mongo_client()
        db = client.get_default_database()
        if db is None:
            db = client["railway"]
        cur = db[SECRETS_COLL].find({})
        n = 0
        for doc in cur:
            k = str(doc.get("key") or "").strip().upper()
            v = str(doc.get("value") or "").strip()
            if not k or not v:
                continue
            CONFIG[k] = v
            n += 1
        client.close()
        GITHUB_TOKEN = CONFIG.get("GITHUB_TOKEN") or GITHUB_TOKEN
        VERCEL_TOKEN = CONFIG.get("VERCEL_TOKEN") or CONFIG.get("VERCEL_TOKEN", "")
        if CONFIG.get("VERCEL_TOKEN"):
            VERCEL_TOKEN = CONFIG["VERCEL_TOKEN"]
        if CONFIG.get("SITE_URL"):
            SITE_URL = CONFIG["SITE_URL"]
        if CONFIG.get("GIT_BRANCH"):
            GIT_BRANCH = CONFIG["GIT_BRANCH"]
        # sync module-level if defined
        return f"loaded {n} secrets from mongo"
    except Exception as e:
        return f"mongo secrets skip: {e}"


def save_secret(key: str, value: str) -> str:
    key = key.strip().upper()
    value = value.strip()
    if not key or not value:
        return "need key + value"
    if key in ("TELEGRAM_BOT_TOKEN",):
        return "bot token stays in agent.py — skip"
    try:
        client = _mongo_client()
        db = client.get_default_database()
        if db is None:
            db = client["railway"]
        db[SECRETS_COLL].update_one(
            {"key": key},
            {"$set": {"key": key, "value": value, "updated": datetime.now(timezone.utc).isoformat()}},
            upsert=True,
        )
        client.close()
        CONFIG[key] = value
        global GITHUB_TOKEN, VERCEL_TOKEN, SITE_URL, GIT_BRANCH
        if key == "GITHUB_TOKEN":
            GITHUB_TOKEN = value
        elif key == "VERCEL_TOKEN":
            VERCEL_TOKEN = value
        elif key == "SITE_URL":
            SITE_URL = value
        elif key == "GIT_BRANCH":
            GIT_BRANCH = value
        return f"saved {key} (len={len(value)}) — live na"
    except Exception as e:
        return f"save fail: {e}"


def mask_secret(v: str) -> str:
    if not v:
        return "(empty)"
    if len(v) <= 8:
        return "***"
    return v[:4] + "…" + v[-4:]


OLLAMA_URL = env("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
OLLAMA_MODEL = env("OLLAMA_MODEL", "qwen2.5:7b")
VERCEL_TOKEN = env(
    "VERCEL_TOKEN",
    "vcp_8bs0mirZlkP4p3go62RyYuK9CM2hRGWMr1RlfhrR3gGxRNWLab2Ytxxx",
)
VERCEL_PROJECT_ID = env("VERCEL_PROJECT_ID", "")
VERCEL_TEAM_ID = env("VERCEL_TEAM_ID", "")
HEALTH_INTERVAL = int(env("HEALTH_INTERVAL_SEC") or "120")
GIT_BRANCH = env("GIT_BRANCH", "main")
AGENT_NAME = env("AGENT_NAME", "AgentShin")
SCREENSHOT_DIR = Path(env("SCREENSHOT_DIR") or str(REPO_PATH / ".agent_shots"))
MAX_CTX_CHARS = int(env("MAX_CTX_CHARS") or "28000")
MAX_EDIT_FILES = int(env("MAX_EDIT_FILES") or "8")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
log = logging.getLogger("agent")

if not TELEGRAM_BOT_TOKEN:
    print("TELEGRAM_BOT_TOKEN empty")
    sys.exit(1)

# pull live secrets before anything git-related
print(load_secrets_from_db())

if not REPO_PATH.is_dir():
    print(f"REPO_PATH wala pa: {REPO_PATH}")
    print("Clone muna: git clone https://github.com/%s.git %s" % (GITHUB_REPO, REPO_PATH))
    # huwag exit — baka i-create pa; warn lang

SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)

_last_up: Optional[bool] = None
_chat_ids_notify: set[int] = {OWNER_TG_ID}
# staged uploads — wait for boss order before touching repo
PENDING_UPLOADS: dict[int, list[dict]] = {}
INBOX_DIR = Path(env("AGENT_INBOX", str(Path.home() / "agent_inbox")))
try:
    INBOX_DIR.mkdir(parents=True, exist_ok=True)
except Exception:
    pass


def allowed(update: Update) -> bool:
    """Sakin lang (8621676055). Ibang user = silent ignore, no reply."""
    u = update.effective_user
    if not u:
        return False
    if u.id != OWNER_TG_ID and u.id not in ALLOWED_IDS:
        log.warning(
            "BLOCKED hijack attempt user_id=%s username=%s chat=%s",
            u.id,
            getattr(u, "username", None),
            update.effective_chat.id if update.effective_chat else None,
        )
        return False
    return True


def run_cmd(args: list[str], cwd: Optional[Path] = None, timeout: int = 120) -> tuple[int, str, str]:
    try:
        p = subprocess.run(
            args,
            cwd=str(cwd or REPO_PATH),
            capture_output=True,
            text=True,
            timeout=timeout,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as e:
        return 1, "", str(e)


def _git_token() -> str:
    return (CONFIG.get("GITHUB_TOKEN") or GITHUB_TOKEN or "").strip()


def ensure_git_remote() -> None:
    """Always origin → vercel-upass with valid token URL."""
    tok = _git_token()
    if not tok:
        log.error("GITHUB_TOKEN empty — /set GITHUB_TOKEN ghp_xxx")
        return
    # GitHub accepts x-access-token:TOKEN or oauth2:TOKEN
    want = f"https://x-access-token:{tok}@github.com/{GITHUB_REPO}.git"
    code, out, _ = run_cmd(["git", "remote", "get-url", "origin"])
    cur = (out or "").strip()
    if code != 0:
        run_cmd(["git", "remote", "add", "origin", want])
        log.info("git remote add → %s", GITHUB_REPO)
        return
    # always refresh token in URL (tokens rotate)
    run_cmd(["git", "remote", "set-url", "origin", want])
    if GITHUB_REPO not in cur.replace(".git", ""):
        log.warning("git remote was wrong repo — forced %s", GITHUB_REPO)


def git_clone_if_needed() -> str:
    if REPO_PATH.is_dir() and ((REPO_PATH / ".git").exists() or (REPO_PATH / "index.html").exists()):
        return f"repo ok: {REPO_PATH}"
    tok = _git_token()
    if not tok:
        return "no GITHUB_TOKEN — cannot clone"
    REPO_PATH.parent.mkdir(parents=True, exist_ok=True)
    url = f"https://x-access-token:{tok}@github.com/{GITHUB_REPO}.git"
    code, o, e = run_cmd(["git", "clone", url, str(REPO_PATH)], cwd=REPO_PATH.parent, timeout=300)
    return f"clone exit={code}\n{o}\n{e}"


def git_status() -> str:
    _, o, e = run_cmd(["git", "status", "--porcelain", "-b"])
    return (o or e).strip() or "(clean)"


def git_pull() -> str:
    ensure_git_remote()
    if not _git_token():
        return "GITHUB_TOKEN empty. Sa Telegram:\n/set GITHUB_TOKEN ghp_yourNewToken"
    br = CONFIG.get("GIT_BRANCH") or GIT_BRANCH or "main"
    code, o, e = run_cmd(["git", "fetch", "origin", br], timeout=180)
    if code != 0:
        msg = (o + e).strip()
        if "Authentication" in msg or "Invalid username" in msg:
            return (
                "git auth fail — token invalid/revoked/expired.\n"
                "create classic PAT with repo scope, then:\n"
                "/set GITHUB_TOKEN ghp_xxxx\n"
                f"detail: {msg[:300]}"
            )
        return f"fetch exit={code}\n{msg[:500]}"
    code2, o2, e2 = run_cmd(["git", "pull", "--ff-only", "origin", br], timeout=180)
    return f"exit={code2}\n{o2}\n{e2}".strip()

def git_commit_push(message: str) -> str:
    ensure_git_remote()
    run_cmd(["git", "add", "-A"])
    code, o, _ = run_cmd(["git", "diff", "--cached", "--name-only"])
    if not (o or "").strip():
        return "Walang changes para i-commit."
    code, o, e = run_cmd(["git", "commit", "-m", message])
    if code != 0 and "nothing to commit" in (o + e).lower():
        return "Walang changes para i-commit."
    if code != 0:
        return f"commit fail:\n{o}\n{e}"
    code2, o2, e2 = run_cmd(["git", "push", "origin", GIT_BRANCH], timeout=180)
    return f"commit ok\npush exit={code2}\n{o2}\n{e2}".strip()


def list_repo_files(limit: int = 80) -> list[str]:
    files: list[str] = []
    skip = {".git", "node_modules", ".next", "__pycache__", ".agent_shots", "dist", "build", ".vercel"}
    for root, dirs, names in os.walk(REPO_PATH):
        dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".")]
        for n in names:
            if n.startswith(".") and n not in (".env.example",):
                continue
            rel = str(Path(root, n).relative_to(REPO_PATH))
            if any(x in rel for x in ("node_modules", ".git/")):
                continue
            files.append(rel)
            if len(files) >= limit:
                return files
    return files


def read_file(rel: str, max_chars: int = 12000) -> str:
    path = (REPO_PATH / rel).resolve()
    if not str(path).startswith(str(REPO_PATH)):
        return "ERROR: path escape blocked"
    if not path.is_file():
        return f"ERROR: not found: {rel}"
    try:
        data = path.read_text(encoding="utf-8", errors="replace")
    except Exception as e:
        return f"ERROR: {e}"
    if len(data) > max_chars:
        return data[:max_chars] + f"\n\n… [truncated {len(data) - max_chars} chars]"
    return data


def write_file(rel: str, content: str) -> str:
    path = (REPO_PATH / rel).resolve()
    if not str(path).startswith(str(REPO_PATH)):
        return "ERROR: path escape blocked"
    low = rel.lower()
    if any(x in low for x in (".env", "credentials", "secret", "id_rsa", ".pem")):
        return "ERROR: refusing to write secret-looking path"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return f"OK wrote {rel} ({len(content)} bytes)"


SYSTEM_PROMPT = f"""Ikaw si {AGENT_NAME} — personal AI agent ni Boss Shin.
Tono: Gen Z Tagalog. Chill, short, no corporate.
Gaya ng: bet, wait lang, locked in, say less, fr, gotchu.
Hindi over-eager. WAIT FOR ORDERS. Walang kusang deploy/push/edit.

HARD RULES:
1) Default = chat only: edits=[], push=false, check_site=false, actions=[].
2) URL request ("bagong url", "latest url", /url) = actions:["fetch_url"] ONLY.
   WALANG edits, WALANG push, WALANG git. URL lang.
3) Edit/push/deploy ONLY kung explicit: "ayusin mo", "i-edit", "i-push", "i-deploy", "commit mo".
4) Never touch .env / secrets.
5) Max {MAX_EDIT_FILES} files.
6) Repo {GITHUB_REPO} · live {SITE_URL}

JSON sa dulo pag may action:

```json
{{
  "reply": "short genz tagalog",
  "edits": [],
  "commit_message": null,
  "push": false,
  "check_site": false,
  "actions": []
}}
```

actions: fetch_url | git_status | list_files | git_pull
push true ONLY with edits AND explicit push/deploy order from boss.
"""


async def ollama_chat(user_text: str, extra_context: str = "") -> str:
    messages = [{"role": "system", "content": SYSTEM_PROMPT}]
    if extra_context:
        messages.append({"role": "system", "content": extra_context[:MAX_CTX_CHARS]})
    messages.append({"role": "user", "content": user_text})
    payload = {
        "model": OLLAMA_MODEL,
        "messages": messages,
        "stream": False,
        "options": {"temperature": 0.3, "num_ctx": 8192},
    }
    async with httpx.AsyncClient(timeout=300.0) as client:
        r = await client.post(f"{OLLAMA_URL}/api/chat", json=payload)
        r.raise_for_status()
        data = r.json()
        return (data.get("message") or {}).get("content") or ""


def extract_json_plan(text: str) -> dict:
    m = re.search(r"```json\s*(\{[\s\S]*?\})\s*```", text)
    if m:
        try:
            return json.loads(m.group(1))
        except json.JSONDecodeError:
            pass
    idx = text.rfind("{")
    if idx >= 0:
        blob = text[idx:]
        depth = 0
        end = -1
        for i, ch in enumerate(blob):
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        if end > 0:
            try:
                return json.loads(blob[:end])
            except json.JSONDecodeError:
                pass
    return {
        "reply": text.strip()[:3500] or "OK.",
        "edits": [],
        "commit_message": None,
        "push": False,
        "check_site": False,
        "actions": [],
    }


def build_context_for_task(task: str) -> str:
    files = list_repo_files(120)
    keywords = [w for w in re.findall(r"[a-zA-Z0-9_\-./]+", task.lower()) if len(w) > 2]
    priority = [
        "index.html",
        "package.json",
        "vercel.json",
        "README.md",
        "app.js",
        "api/check.js",
        "public/app.js",
    ]
    chosen: list[str] = []
    for pth in priority:
        if (REPO_PATH / pth).is_file() and pth not in chosen:
            chosen.append(pth)
    for f in files:
        fl = f.lower()
        if any(k in fl for k in keywords) and f not in chosen:
            chosen.append(f)
        if len(chosen) >= 10:
            break
    parts = [
        f"REPO_PATH={REPO_PATH}",
        f"SITE_URL={SITE_URL}",
        f"branch={GIT_BRANCH}",
        "FILES:\n" + "\n".join(files[:60]),
    ]
    for rel in chosen[:10]:
        parts.append(f"\n===== FILE: {rel} =====\n{read_file(rel)}")
    return "\n".join(parts)[:MAX_CTX_CHARS]


# ── Vercel URL (bagong deployment URL) ───────────────────────────────────────
def _vercel_headers() -> dict:
    return {"Authorization": f"Bearer {VERCEL_TOKEN}"}


def _vercel_params() -> dict:
    p: dict[str, Any] = {}
    if VERCEL_TEAM_ID:
        p["teamId"] = VERCEL_TEAM_ID
    return p


def _norm_url(u: Optional[str]) -> Optional[str]:
    if not u:
        return None
    u = str(u).strip()
    if not u.startswith("http"):
        u = "https://" + u
    return u


async def fetch_latest_vercel_url(wait_ready: bool = False, max_wait_sec: int = 90) -> dict:
    """
    Kunin ang latest deployment URL + production domain.
    Ina-update ang global SITE_URL (production kung meron, else latest deploy).
    """
    global SITE_URL
    out: dict[str, Any] = {
        "ok": False,
        "url": SITE_URL,
        "production_url": None,
        "state": None,
        "deployment_id": None,
        "active_site_url": SITE_URL,
        "raw_note": "",
    }
    if not VERCEL_TOKEN:
        out["raw_note"] = "VERCEL_TOKEN missing — di makukuha ang new URL."
        return out

    headers = _vercel_headers()
    async with httpx.AsyncClient(timeout=45.0, headers=headers) as client:
        project_id = VERCEL_PROJECT_ID

        if not project_id and GITHUB_REPO:
            try:
                pr = await client.get(
                    "https://api.vercel.com/v9/projects",
                    params={**_vercel_params(), "search": GITHUB_REPO.split("/")[-1], "limit": 20},
                )
                if pr.status_code == 200:
                    for proj in (pr.json() or {}).get("projects") or []:
                        link = proj.get("link") or {}
                        repo = f"{link.get('org') or link.get('owner') or ''}/{link.get('repo') or ''}".strip("/")
                        name = proj.get("name") or ""
                        if GITHUB_REPO.lower() in repo.lower() or name in GITHUB_REPO or GITHUB_REPO.endswith(name):
                            project_id = proj.get("id")
                            targets = (proj.get("targets") or {}).get("production") or {}
                            prod = targets.get("alias") or targets.get("url")
                            aliases = proj.get("alias") or []
                            if not prod and aliases:
                                a0 = aliases[0]
                                prod = a0 if isinstance(a0, str) else (a0 or {}).get("domain")
                            out["production_url"] = _norm_url(prod)
                            break
            except Exception as e:
                out["raw_note"] += f" project_search:{e}"

        async def once():
            q = {**_vercel_params(), "limit": 5}
            if project_id:
                q["projectId"] = project_id
            r = await client.get("https://api.vercel.com/v6/deployments", params=q)
            if r.status_code != 200:
                return None, f"deployments HTTP {r.status_code}: {(r.text or '')[:200]}"
            items = (r.json() or {}).get("deployments") or []
            if not items:
                return None, "no deployments"
            return items[0], None

        dep, err = await once()
        if wait_ready:
            deadline = time.time() + max_wait_sec
            while time.time() < deadline:
                dep, err = await once()
                if dep:
                    st = (dep.get("readyState") or dep.get("state") or "").upper()
                    if st in ("READY", "ACTIVE"):
                        break
                await asyncio.sleep(5)

        if not dep:
            out["raw_note"] = err or "no deployment"
            return out

        out["state"] = dep.get("readyState") or dep.get("state")
        out["deployment_id"] = dep.get("uid") or dep.get("id")
        out["url"] = _norm_url(dep.get("url"))
        out["ok"] = True
        prefer = out.get("production_url") or out.get("url")
        if prefer:
            SITE_URL = prefer
            out["active_site_url"] = SITE_URL
        out["raw_note"] = f"state={out['state']} dep={out['deployment_id']}"
        return out


async def vercel_status() -> str:
    if not VERCEL_TOKEN:
        return "VERCEL_TOKEN not set — kailangan para kunin ang new URL."
    info = await fetch_latest_vercel_url(wait_ready=False)
    lines = [
        f"Active SITE_URL: {SITE_URL}",
        f"Latest deploy URL: {info.get('url')}",
        f"Production URL: {info.get('production_url') or 'n/a'}",
        f"State: {info.get('state')}",
        f"Deployment: {info.get('deployment_id')}",
        info.get("raw_note") or "",
    ]
    try:
        async with httpx.AsyncClient(timeout=30.0, headers=_vercel_headers()) as client:
            q = {**_vercel_params(), "limit": 3}
            if VERCEL_PROJECT_ID:
                q["projectId"] = VERCEL_PROJECT_ID
            r = await client.get("https://api.vercel.com/v6/deployments", params=q)
            if r.status_code == 200:
                for d in (r.json() or {}).get("deployments") or []:
                    u = _norm_url(d.get("url"))
                    st = d.get("readyState") or d.get("state")
                    lines.append(f"- {st}: {u}")
            else:
                lines.append(f"list HTTP {r.status_code}: {(r.text or '')[:200]}")
    except Exception as e:
        lines.append(f"err: {e}")
    return "\n".join(lines)


async def check_site(screenshot: bool = True) -> dict[str, Any]:
    result: dict[str, Any] = {
        "url": SITE_URL,
        "ok": False,
        "status": None,
        "error": None,
        "screenshot": None,
        "ts": datetime.now(timezone.utc).isoformat(),
    }
    try:
        async with httpx.AsyncClient(timeout=25.0, follow_redirects=True) as client:
            r = await client.get(SITE_URL, headers={"User-Agent": "AgentShinHealth/1.0"})
            result["status"] = r.status_code
            result["ok"] = 200 <= r.status_code < 400
    except Exception as e:
        result["error"] = str(e)
        result["ok"] = False

    if screenshot and HAS_PW:
        shot = SCREENSHOT_DIR / f"site_{int(time.time())}.png"
        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch(headless=True)
                page = await browser.new_page(viewport={"width": 1280, "height": 720})
                resp = await page.goto(SITE_URL, wait_until="domcontentloaded", timeout=45000)
                if resp is not None:
                    result["status"] = resp.status
                    result["ok"] = 200 <= resp.status < 400
                await page.screenshot(path=str(shot), full_page=False)
                await browser.close()
            result["screenshot"] = str(shot)
        except Exception as e:
            result["error"] = (result.get("error") or "") + f" | pw: {e}"
    elif screenshot and not HAS_PW:
        result["error"] = (result.get("error") or "") + " | playwright not installed"
    return result


async def apply_plan(plan: dict, context: ContextTypes.DEFAULT_TYPE, chat_id: int, user_text: str = "") -> str:
    notes: list[str] = []
    notes.append(plan.get("reply") or "OK.")

    acts = [str(a).lower().strip() for a in (plan.get("actions") or [])]
    url_only = bool(acts) and all(a in ("fetch_url", "get_url", "vercel_url") for a in acts)
    if url_only:
        plan["edits"] = []
        plan["push"] = False
        plan["check_site"] = False

    for act in plan.get("actions") or []:
        a = str(act).lower().strip()
        if a == "git_pull":
            notes.append("git_pull:\n" + git_pull())
        elif a == "git_status":
            notes.append("git_status:\n" + git_status())
        elif a == "list_files":
            notes.append("files:\n" + "\n".join(list_repo_files(50)))
        elif a in ("fetch_url", "get_url", "vercel_url"):
            info = await fetch_latest_vercel_url(wait_ready=True, max_wait_sec=60)
            notes.append(
                f"URL active={SITE_URL}\n"
                f"deploy={info.get('url')}\n"
                f"prod={info.get('production_url')}\n"
                f"state={info.get('state')}"
            )

    edits = plan.get("edits") or []
    if not isinstance(edits, list):
        edits = []
    written: list[str] = []
    for ed in edits[:MAX_EDIT_FILES]:
        if not isinstance(ed, dict):
            continue
        path = str(ed.get("path") or "").strip().lstrip("./")
        content = ed.get("content")
        if not path or content is None:
            continue
        if not isinstance(content, str):
            content = json.dumps(content, ensure_ascii=False, indent=2)
        written.append(f"{path}: {write_file(path, content)}")
    if written:
        notes.append("writes:\n" + "\n".join(written))

    # never push unless boss explicitly ordered push/deploy
    ut = (user_text or "").lower()
    explicit_push = any(
        k in ut
        for k in (
            "i-push", "ipush", "push mo", "i-deploy", "ideploy", "deploy mo",
            "i-commit", "commit mo", "push natin", "deploy natin", "ship mo",
            "push to github", "git push",
        )
    )
    do_push = bool(plan.get("push")) and bool(written) and explicit_push
    if bool(plan.get("push")) and bool(written) and not explicit_push:
        notes.append('held the push — sabihin "i-push" / "i-deploy" kung ship na. say less.')
    if do_push:
        msg = plan.get("commit_message") or f"agent: update {datetime.now().strftime('%Y-%m-%d %H:%M')}"
        notes.append("git:\n" + git_commit_push(str(msg)[:180]))
        notes.append("pushed. vercel redeploys alone — /url later for the link.")

    if plan.get("check_site") or do_push:
        health = await check_site(screenshot=True)
        notes.append(
            f"site: ok={health.get('ok')} status={health.get('status')} "
            f"url={health.get('url')} err={health.get('error')}"
        )
        shot = health.get("screenshot")
        if shot and Path(shot).is_file():
            try:
                with open(shot, "rb") as f:
                    await context.bot.send_photo(
                        chat_id=chat_id,
                        photo=InputFile(f, filename="site.png"),
                        caption=f"{SITE_URL} · HTTP {health.get('status')} · ok={health.get('ok')}",
                    )
            except Exception as e:
                notes.append(f"screenshot send fail: {e}")

    return "\n\n".join(notes)[:4000]



async def cmd_secrets(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    lines = ["live secrets (masked):"]
    for k in sorted(CONFIG.keys()):
        lines.append(f"  {k} = {mask_secret(CONFIG.get(k, ''))}")
    lines.append("")
    lines.append("set: /set GITHUB_TOKEN ghp_xxx")
    lines.append("     /set VERCEL_TOKEN vcp_xxx")
    lines.append("     /set SITE_URL https://….vercel.app")
    lines.append("reload: /reload_secrets")
    await update.message.reply_text("\n".join(lines)[:3500])


async def cmd_set(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """ /set KEY value... """
    if not allowed(update):
        return
    text = (update.message.text or "").strip()
    # /set KEY VALUE (value may have spaces)
    parts = text.split(None, 2)
    if len(parts) < 3:
        await update.message.reply_text("usage: /set GITHUB_TOKEN ghp_xxxx")
        return
    key, val = parts[1], parts[2]
    msg = save_secret(key, val)
    if key.upper() == "GITHUB_TOKEN":
        ensure_git_remote()
    await update.message.reply_text(msg)


async def cmd_reload_secrets(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    msg = load_secrets_from_db()
    ensure_git_remote()
    await update.message.reply_text(msg + f"\nGITHUB_TOKEN={mask_secret(_git_token())}")


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    _chat_ids_notify.add(update.effective_chat.id)
    await update.message.reply_text(
        f"yo. {AGENT_NAME} here — locked to you only.\n"
        f"site: {SITE_URL}\n"
        f"repo: {GITHUB_REPO}\n"
        f"path: {REPO_PATH}\n"
        f"brain: {OLLAMA_MODEL}\n\n"
        "cmds: /status · /url · /pending · /clear_pending · /pull · /files · /vercel · /help\n\n"
        "i wait for orders. url only → /url. ship → sabihin explicit i-push.\n"
        "no random deploys, fr."
    )


async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    await update.message.reply_text(
        "Direktahin mo ako sa Tagalog.\n"
        "• /url — latest / production URL after redeploy\n"
        "• check mo site ko\n"
        "• paayos yung index.html\n"
        "Push sa GitHub = auto Vercel redeploy; kukuha ako ng new URL."
    )


async def cmd_status(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    await update.message.reply_text("checking site rn…")
    h = await check_site(screenshot=True)
    await update.message.reply_text(
        f"URL: {h['url']}\nOK: {h['ok']}\nHTTP: {h['status']}\n"
        f"Err: {h.get('error') or 'none'}\nGit: {git_status()[:400]}"
    )
    shot = h.get("screenshot")
    if shot and Path(shot).is_file():
        with open(shot, "rb") as f:
            await update.message.reply_photo(photo=InputFile(f, filename="status.png"))


async def cmd_url(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    await update.message.reply_text("bet, grabbing latest url… wait lang")
    info = await fetch_latest_vercel_url(wait_ready=True, max_wait_sec=90)
    await update.message.reply_text(
        f"Active SITE_URL (health checks):\n{SITE_URL}\n\n"
        f"Latest deployment URL:\n{info.get('url')}\n\n"
        f"Production URL:\n{info.get('production_url') or 'n/a'}\n\n"
        f"State: {info.get('state')}\n"
        f"Deployment ID: {info.get('deployment_id')}\n"
        f"{info.get('raw_note') or ''}"
    )


async def cmd_pull(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    await update.message.reply_text(git_pull()[:3500])


async def cmd_files(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    if _is_server_api_dir(REPO_PATH) or not _is_vercel_upass_dir(REPO_PATH):
        await update.message.reply_text(
            "wrong folder locked out.\n"
            f"REPO_PATH={REPO_PATH}\n"
            "expected website clone: /data/home/vercel-upass\n"
            "with index.html / api/ / public/\n"
            "not server_api (Lookup.py, tunnel_*.sh, hostserver).\n\n"
            "fix:\n"
            "  git clone https://github.com/sojunjunursal-lang/vercel-upass.git /data/home/vercel-upass\n"
            "then restart agent.py"
        )
        return
    files = list_repo_files(80)
    head = f"REPO={GITHUB_REPO}\nPATH={REPO_PATH}\n\n"
    await update.message.reply_text(head + "\n".join(files)[:3400])


async def cmd_where(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    code, remote, _ = run_cmd(["git", "remote", "get-url", "origin"])
    await update.message.reply_text(
        f"GITHUB_REPO={GITHUB_REPO}\n"
        f"REPO_PATH={REPO_PATH}\n"
        f"is_vercel_upass={_is_vercel_upass_dir(REPO_PATH)}\n"
        f"is_server_api={_is_server_api_dir(REPO_PATH)}\n"
        f"has index.html={(REPO_PATH / 'index.html').exists()}\n"
        f"has api/={(REPO_PATH / 'api').is_dir()}\n"
        f"has hostserver.py={(REPO_PATH / 'hostserver.py').exists()}\n"
        f"git remote={remote.strip() if code == 0 else 'n/a'}\n"
        f"SITE_URL={SITE_URL}"
    )


async def cmd_vercel(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    await update.message.reply_text("pulling vercel info…")
    await update.message.reply_text((await vercel_status())[:3500])



def _pending_for(uid: int) -> list:
    return PENDING_UPLOADS.setdefault(uid, [])


def _list_pending(uid: int) -> str:
    items = _pending_for(uid)
    if not items:
        return "(walang pending file)"
    lines = []
    for i, it in enumerate(items, 1):
        lines.append(f"{i}. {it.get('name')} ({it.get('size', 0)} bytes) → {it.get('path')}")
    return "\n".join(lines)


async def on_document(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Receive file → stage only → ASK what to do. No repo write yet."""
    if not allowed(update):
        return
    msg = update.message
    if not msg or not msg.document:
        return
    doc = msg.document
    uid = update.effective_user.id
    _chat_ids_notify.add(update.effective_chat.id)

    name = doc.file_name or f"file_{doc.file_id[:8]}"
    # safety: size cap 40MB
    if doc.file_size and doc.file_size > 40 * 1024 * 1024:
        await msg.reply_text("file too big fr (max ~40MB).")
        return

    await msg.reply_text(f"got the file `{name}` — downloading…")
    try:
        tg_file = await context.bot.get_file(doc.file_id)
        safe = "".join(c if c.isalnum() or c in "._-+" else "_" for c in name)[:180]
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        dest = INBOX_DIR / f"{stamp}_{safe}"
        await tg_file.download_to_drive(custom_path=str(dest))
    except Exception as e:
        await msg.reply_text(f"download fail: {e}")
        return

    entry = {
        "name": name,
        "path": str(dest),
        "size": dest.stat().st_size if dest.exists() else 0,
        "is_zip": name.lower().endswith(".zip"),
    }
    _pending_for(uid).append(entry)

    tip = (
        f"locked in. staged:\n`{name}`\n\n"
        f"pending files:\n{_list_pending(uid)}\n\n"
        "ano gagawin dito? wait for your order — di ko gagalawin ang repo hangga't di ka nagsabi.\n\n"
        "examples:\n"
        "• ilagay bilang `public/app.js`\n"
        "• replace `hostserver.py` (VPS path / repo path)\n"
        "• extract zip into repo root\n"
        "• extract zip, replace `api/auth.js` and `api/_security.js`\n"
        "• clear pending\n"
        "• after place: sabihin `i-push` kung i-ship sa github\n"
    )
    await msg.reply_text(tip)


async def cmd_pending(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    uid = update.effective_user.id
    await update.message.reply_text("pending:\n" + _list_pending(uid))


async def cmd_clear_pending(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    uid = update.effective_user.id
    items = PENDING_UPLOADS.pop(uid, [])
    for it in items:
        try:
            Path(it["path"]).unlink(missing_ok=True)
        except Exception:
            pass
    await update.message.reply_text("pending cleared. clean slate.")


def _safe_repo_dest(rel: str) -> Optional[Path]:
    rel = rel.strip().lstrip("./")
    if not rel or ".." in rel.split("/"):
        return None
    low = rel.lower()
    if any(x in low for x in (".env", "id_rsa", ".pem", "credentials")):
        return None
    dest = (REPO_PATH / rel).resolve()
    if not str(dest).startswith(str(REPO_PATH)):
        return None
    return dest


def apply_upload_order(uid: int, order: str) -> str:
    """Place staged files into repo per boss order. No git push here."""
    items = list(_pending_for(uid))
    if not items:
        return "walang pending file. send file muna."

    low = order.lower().strip()
    if low in ("clear", "clear pending", "cancel", "discard"):
        PENDING_UPLOADS.pop(uid, None)
        return "pending discarded. say less."

    notes: list[str] = []

    # extract zip into repo root or subfolder
    if "extract" in low or "unzip" in low:
        zips = [it for it in items if it.get("is_zip")]
        if not zips:
            return "no zip in pending."
        # optional subdir: extract to public/ etc
        sub = ""
        for token in order.replace("`", " ").split():
            if "/" in token and not token.endswith(".zip"):
                sub = token.strip().strip("`")
                break
        base = REPO_PATH if not sub else _safe_repo_dest(sub)
        if base is None:
            return "bad extract path."
        base.mkdir(parents=True, exist_ok=True)
        for it in zips:
            try:
                with zipfile.ZipFile(it["path"], "r") as zf:
                    # prevent zip slip
                    for info in zf.infolist():
                        target = (base / info.filename).resolve()
                        if not str(target).startswith(str(base.resolve())):
                            continue
                        if info.is_dir():
                            target.mkdir(parents=True, exist_ok=True)
                        else:
                            target.parent.mkdir(parents=True, exist_ok=True)
                            with zf.open(info) as src, open(target, "wb") as out:
                                shutil.copyfileobj(src, out)
                notes.append(f"extracted {it['name']} → {base.relative_to(REPO_PATH) if base != REPO_PATH else '.'}")
            except Exception as e:
                notes.append(f"extract fail {it['name']}: {e}")
        notes.append("files placed. repo updated locally. walang push unless you say i-push.")
        return "\n".join(notes)

    # replace / ilagay bilang path
    # patterns: "ilagay bilang public/app.js", "replace api/auth.js", "as hostserver.py"
    import re as _re
    paths = _re.findall(r"[`\"']?([\w./\-]+\.[\w]+)[`\"']?", order)
    # also backtick paths
    if not paths:
        # try "sa public/app.js"
        m = _re.search(r"(?:bilang|as|sa|to|into|replace)\s+[`]?([\w./\-]+)", order, _re.I)
        if m:
            paths = [m.group(1)]

    if paths and len(items) == 1 and not items[0].get("is_zip"):
        rel = paths[-1]
        dest = _safe_repo_dest(rel)
        if not dest:
            return f"blocked path: {rel}"
        dest.parent.mkdir(parents=True, exist_ok=True)
        # delete old then copy new
        if dest.exists():
            dest.unlink()
            notes.append(f"deleted old `{rel}`")
        shutil.copy2(items[0]["path"], dest)
        notes.append(f"placed `{items[0]['name']}` → `{rel}`")
        notes.append("local repo updated. no github push yet — say i-push if ship.")
        return "\n".join(notes)

    # multi-file: match by filename
    if paths:
        used = set()
        for rel in paths:
            dest = _safe_repo_dest(rel)
            if not dest:
                notes.append(f"skip bad path {rel}")
                continue
            base = Path(rel).name.lower()
            match = None
            for it in items:
                if it["path"] in used:
                    continue
                if Path(it["name"]).name.lower() == base or base in it["name"].lower():
                    match = it
                    break
            if not match and len(items) == 1 and len(paths) == 1:
                match = items[0]
            if not match:
                notes.append(f"no staged file matched for {rel}")
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.exists():
                dest.unlink()
                notes.append(f"deleted old `{rel}`")
            shutil.copy2(match["path"], dest)
            used.add(match["path"])
            notes.append(f"placed `{match['name']}` → `{rel}`")
        if notes:
            notes.append("local only. i-push when you want github/vercel.")
            return "\n".join(notes)

    return (
        "di ko sure yung target path.\n"
        "sabihin example:\n"
        "• ilagay bilang public/app.js\n"
        "• replace api/auth.js\n"
        "• extract zip into repo\n"
        f"pending:\n{_list_pending(uid)}"
    )



async def on_text(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    if not update.message or not update.message.text:
        return
    _chat_ids_notify.add(update.effective_chat.id)
    text = update.message.text.strip()
    if not text:
        return

    uid = update.effective_user.id
    low0 = text.lower().strip()

    # if may pending upload at orders about it → handle without random LLM deploy
    if _pending_for(uid) and any(
        k in low0
        for k in (
            "ilagay", "replace", "extract", "unzip", "sa ", "bilang", "as ",
            "clear pending", "discard", "pending", "i-push", "ipush",
            "deploy", "commit", "lagay", "update repo", "sa repo",
        )
    ):
        # place files first if path/extract order
        if any(k in low0 for k in ("ilagay", "replace", "extract", "unzip", "bilang", "lagay", "sa repo", "update repo")):
            result = apply_upload_order(uid, text)
            await update.message.reply_text(result[:3500])
            # push only if explicit in same message
            if any(k in low0 for k in ("i-push", "ipush", "i-deploy", "git push", "ship mo")):
                msg = f"agent: inbox apply {datetime.now().strftime('%Y-%m-%d %H:%M')}"
                await update.message.reply_text(git_commit_push(msg)[:2000])
            return
        if low0 in ("pending", "/pending", "ano pending"):
            await update.message.reply_text("pending:\n" + _list_pending(uid))
            return
        if "clear" in low0 and "pending" in low0:
            await cmd_clear_pending(update, context)
            return

    # shortcut natural language for URL
    low = text.lower()
    if any(
        x in low
        for x in (
            "new url",
            "bagong url",
            "anong url",
            "ano url",
            "kunin url",
            "get url",
            "live url",
            "vercel url",
        )
    ):
        await cmd_url(update, context)
        return

    await update.message.chat.send_action("typing")
    await update.message.reply_text("gotchu, one sec…")
    try:
        low2 = text.lower()
        # pure URL ask → no LLM, no github
        _url_keys = (
            "new url", "bagong url", "anong url", "ano url", "kunin url",
            "get url", "live url", "vercel url", "latest url", "newest url",
            "current url", "deploy url",
        )
        _edit_keys = ("edit", "push", "deploy mo", "ayusin", "gawan", "i-push", "i-deploy")
        if any(x in low2 for x in _url_keys) and not any(x in low2 for x in _edit_keys):
            await cmd_url(update, context)
            return

        ctx = build_context_for_task(text)
        raw = await ollama_chat(text, extra_context=ctx)
        plan = extract_json_plan(raw)
        if not plan.get("edits"):
            plan["push"] = False
        if not any(k in low2 for k in ("push", "deploy", "commit", "ship")):
            plan["push"] = False
        result = await apply_plan(plan, context, update.effective_chat.id, user_text=text)
        await update.message.reply_text(result[:4000])
    except Exception as e:
        log.exception("on_text")
        await update.message.reply_text(f"May error Boss:\n{e}\n{traceback.format_exc()[-800:]}")


async def health_loop(app: Application):
    global _last_up
    await asyncio.sleep(15)
    while True:
        try:
            h = await check_site(screenshot=False)
            up = bool(h.get("ok"))
            log.info("health ok=%s status=%s url=%s", up, h.get("status"), SITE_URL)
            if _last_up is None:
                _last_up = up
            elif _last_up and not up:
                for cid in list(_chat_ids_notify):
                    try:
                        await app.bot.send_message(
                            cid,
                            f"⚠️ Site DOWN\n{SITE_URL}\nHTTP: {h.get('status')}\n{h.get('error')}",
                        )
                    except Exception:
                        pass
                try:
                    git_pull()
                except Exception:
                    pass
                await asyncio.sleep(20)
                h2 = await check_site(screenshot=True)
                for cid in list(_chat_ids_notify):
                    try:
                        await app.bot.send_message(
                            cid,
                            f"Recheck: ok={h2.get('ok')} HTTP={h2.get('status')}\n{SITE_URL}",
                        )
                        shot = h2.get("screenshot")
                        if shot and Path(shot).is_file():
                            with open(shot, "rb") as f:
                                await app.bot.send_photo(cid, photo=InputFile(f, filename="down.png"))
                    except Exception:
                        pass
                _last_up = bool(h2.get("ok"))
            elif (not _last_up) and up:
                for cid in list(_chat_ids_notify):
                    try:
                        await app.bot.send_message(cid, f"✅ Site BACK online: {SITE_URL}")
                    except Exception:
                        pass
                _last_up = True
            else:
                _last_up = up
        except Exception:
            log.exception("health_loop")
        await asyncio.sleep(max(60, HEALTH_INTERVAL))


async def post_init(app: Application):
    asyncio.create_task(health_loop(app))
    log.info("health loop interval=%ss", HEALTH_INTERVAL)


def main():
    log.info(
        "starting %s GITHUB_REPO=%s REPO_PATH=%s site=%s model=%s OWNER=%s",
        AGENT_NAME,
        GITHUB_REPO,
        REPO_PATH,
        SITE_URL,
        OLLAMA_MODEL,
        OWNER_TG_ID,
    )
    if "server_api" in str(REPO_PATH).lower() and "vercel-upass" not in str(REPO_PATH).lower():
        log.error("REFUSING server_api path — clone vercel-upass to /data/home/vercel-upass")
    print(load_secrets_from_db())
    print(git_clone_if_needed())
    ensure_git_remote()
    app = Application.builder().token(TELEGRAM_BOT_TOKEN).post_init(post_init).build()

    # Layer 1: PTB filter — ibang user di makakarating sa handler
    owner = filters.User(user_id=OWNER_TG_ID)

    app.add_handler(CommandHandler("start", cmd_start, filters=owner))
    app.add_handler(CommandHandler("secrets", cmd_secrets, filters=owner))
    app.add_handler(CommandHandler("set", cmd_set, filters=owner))
    app.add_handler(CommandHandler("reload_secrets", cmd_reload_secrets, filters=owner))
    app.add_handler(CommandHandler("help", cmd_help, filters=owner))
    app.add_handler(CommandHandler("status", cmd_status, filters=owner))
    app.add_handler(CommandHandler("url", cmd_url, filters=owner))
    app.add_handler(CommandHandler("pull", cmd_pull, filters=owner))
    app.add_handler(CommandHandler("files", cmd_files, filters=owner))
    app.add_handler(CommandHandler("where", cmd_where, filters=owner))
    app.add_handler(CommandHandler("vercel", cmd_vercel, filters=owner))
    app.add_handler(CommandHandler("pending", cmd_pending, filters=owner))
    app.add_handler(CommandHandler("clear_pending", cmd_clear_pending, filters=owner))
    app.add_handler(MessageHandler(filters.Document.ALL & owner, on_document))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND & owner, on_text))

    # Layer 2: catch-all — log + silent drop (no reply to strangers)
    async def _reject_stranger(update: Update, context: ContextTypes.DEFAULT_TYPE):
        u = update.effective_user
        if u and u.id != OWNER_TG_ID:
            log.warning(
                "DROP stranger id=%s user=@%s",
                u.id,
                getattr(u, "username", None),
            )
        # walang reply — iwas leak na may bot

    app.add_handler(MessageHandler(filters.ALL, _reject_stranger), group=99)

    app.run_polling(drop_pending_updates=True)


if __name__ == "__main__":
    main()
