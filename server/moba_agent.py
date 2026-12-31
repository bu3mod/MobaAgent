#!/usr/bin/env python3
"""MobaAgent server: self-hosted personal agent (Ollama + tools + sandbox + reminders).

Stdlib only. Run: python3 moba_agent.py [--home DIR] [--port 8765] [--host 0.0.0.0]
Config: <home>/config.json (created with defaults), token: <home>/token.txt
"""
import argparse, base64, datetime, hashlib, hmac, html, json, os, pathlib, queue, re
import secrets, shutil, sqlite3, subprocess, sys, threading, time, urllib.parse, urllib.request, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.4.4"
HOME = pathlib.Path(os.environ.get("MOBA_HOME", pathlib.Path(__file__).resolve().parent.parent / "agent_home"))
CLIENT_DIR = pathlib.Path(__file__).resolve().parent.parent / "client"

DEFAULT_CONFIG = {
    "ollama_url": "http://127.0.0.1:11434",
    "model": "qwen3.8:27b",
    "temperature": 0.6,
    "num_ctx": 32768,
    "think": True,
    "approval_mode": "ask_dangerous",   # auto | ask_dangerous | ask_all
    "sandbox_backend": "bwrap",          # bwrap | docker | host
    "sandbox_network": True,
    "shell_timeout": 120,
    "max_tool_steps": 24,
    "webhook_url": "",                   # generic notify webhook (user-supplied; e.g. own relay)
    "timezone": "Asia/Tokyo",
    "agent_name": "MobaAgent",
    "avatar_emoji": "🤖",
    "show_thinking": True,
    "feed_brief": "ユーザーのプロジェクトと目標に役立つ短い記事を書く。新しい視点、進捗の整理、次の一手を提案する。",
}

# ---------------------------------------------------------------- config / db
def load_config():
    HOME.mkdir(parents=True, exist_ok=True)
    (HOME / "workspace").mkdir(exist_ok=True)
    (HOME / "memory").mkdir(exist_ok=True)
    p = HOME / "config.json"
    cfg = dict(DEFAULT_CONFIG)
    if p.exists():
        try: cfg.update(json.loads(p.read_text()))
        except Exception: pass
    else:
        p.write_text(json.dumps(cfg, ensure_ascii=False, indent=2))
    return cfg

CONFIG = load_config()
CONFIG_LOCK = threading.Lock()

def save_config():
    with CONFIG_LOCK:
        (HOME / "config.json").write_text(json.dumps(CONFIG, ensure_ascii=False, indent=2))

def get_token():
    p = HOME / "token.txt"
    if p.exists() and p.read_text().strip():
        return p.read_text().strip()
    t = secrets.token_urlsafe(24)
    p.write_text(t + "\n"); os.chmod(p, 0o600)
    return t

TOKEN = get_token()
DB_LOCK = threading.Lock()

def db():
    conn = sqlite3.connect(HOME / "moba.db", timeout=30)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with DB_LOCK, db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, title TEXT, created REAL, updated REAL);
        CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY, session TEXT, role TEXT, content TEXT, meta TEXT, created REAL);
        CREATE TABLE IF NOT EXISTS reminders(id TEXT PRIMARY KEY, title TEXT, body TEXT, due REAL, repeat TEXT,
            kind TEXT, session TEXT, enabled INTEGER, last_fired REAL, created REAL);
        CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY, title TEXT, state TEXT, note TEXT, created REAL, updated REAL);
        CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, run TEXT, tool TEXT, args TEXT, state TEXT, created REAL, decided REAL);
        CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, session TEXT, state TEXT, created REAL, finished REAL);
        CREATE TABLE IF NOT EXISTS feed_posts(id TEXT PRIMARY KEY, title TEXT, body TEXT, created REAL);
        CREATE TABLE IF NOT EXISTS ideas(id TEXT PRIMARY KEY, title TEXT, body TEXT, state TEXT, created REAL);
        CREATE TABLE IF NOT EXISTS goal_entries(id TEXT PRIMARY KEY, goal TEXT, body TEXT, created REAL);
        """)

# ---------------------------------------------------------------- events (SSE)
SUBSCRIBERS = []
SUB_LOCK = threading.Lock()

def emit(event, data):
    msg = {"event": event, "data": data, "ts": time.time()}
    with SUB_LOCK:
        for q in list(SUBSCRIBERS):
            try: q.put_nowait(msg)
            except Exception: pass
    return msg

# ---------------------------------------------------------------- helpers
def now_iso():
    try:
        from zoneinfo import ZoneInfo
        return datetime.datetime.now(ZoneInfo(CONFIG.get("timezone", "Asia/Tokyo"))).isoformat(timespec="seconds")
    except Exception:
        return datetime.datetime.now().astimezone().isoformat(timespec="seconds")

def workspace():
    return (HOME / "workspace").resolve()

def safe_path(rel, base=None):
    base = (base or workspace()).resolve()
    p = (base / str(rel).lstrip("/")).resolve()
    if base != p and base not in p.parents:
        raise ValueError(f"path escapes sandbox: {rel}")
    return p

def http_json(url, payload=None, timeout=30, headers=None, method=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method or ("POST" if data else "GET"),
        headers={"Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = r.read()
        return json.loads(body) if body else {}

def notify(title, body):
    emit("notify", {"title": title, "body": body})
    url = CONFIG.get("webhook_url", "").strip()
    if url:
        def send():
            try: http_json(url, {"title": title, "body": body, "source": "MobaAgent", "ts": now_iso()}, timeout=10)
            except Exception as e: print("webhook failed:", e, file=sys.stderr)
        threading.Thread(target=send, daemon=True).start()

# ---------------------------------------------------------------- sandbox shell
DANGEROUS = re.compile(r"(rm\s+-rf|mkfs|dd\s+if=|shutdown|reboot|:\(\)\s*\{|curl[^|]*\|\s*(ba)?sh|wget[^|]*\|\s*(ba)?sh|chmod\s+-R\s+777|>\s*/dev/sd)", re.I)

def run_shell(command, timeout=None):
    started = time.time()
    timeout = int(timeout or CONFIG.get("shell_timeout", 120))
    backend = CONFIG.get("sandbox_backend", "bwrap")
    ws = workspace()
    if backend == "bwrap" and shutil.which("bwrap"):
        def bwrap_args(minimal=False):
            args = ["bwrap", "--die-with-parent", "--unshare-all"]
            if CONFIG.get("sandbox_network"): args.append("--share-net")
            for d in ("/usr", "/etc"):
                if pathlib.Path(d).exists(): args += ["--ro-bind", d, d]
            if minimal:
                args += ["--tmpfs", "/dev"]
            else:
                args += ["--proc", "/proc", "--dev", "/dev"]
            args += ["--tmpfs", "/tmp",
                     "--symlink", "usr/bin", "/bin", "--symlink", "usr/sbin", "/sbin",
                     "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
                     "--bind", str(ws), "/workspace", "--chdir", "/workspace",
                     "--setenv", "HOME", "/workspace", "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
                     "/bin/bash", "-lc", command]
            return args
        out, err, code = _run_proc(bwrap_args(), ws, timeout)
        # some hosts forbid mounting proc/dev in user namespaces; retry minimal
        if code != 0 and err.startswith("bwrap:") and not cancelled():
            out, err, code = _run_proc(bwrap_args(minimal=True), ws, timeout)
    elif backend == "docker" and shutil.which("docker"):
        args = ["docker", "run", "--rm", "-v", f"{ws}:/workspace", "-w", "/workspace",
                "--memory", "4g", "--cpus", "4"] + ([] if CONFIG.get("sandbox_network") else ["--network", "none"]) + \
               ["ubuntu:24.04", "bash", "-lc", command]
        out, err, code = _run_proc(args, ws, timeout)
    else:
        backend = "host"
        out, err, code = _run_proc(["/bin/bash", "-lc", command], ws, timeout)
    cap = 20000
    return {"backend": backend, "exit_code": code, "seconds": round(time.time() - started, 2),
            "stdout": out[-cap:], "stderr": err[-cap:]}

def _run_proc(args, ws, timeout):
    proc = subprocess.Popen(args, cwd=str(ws), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    rid = getattr(EVENT_SESSION, "run", None)
    with ACTIVE_RUNS_LOCK:
        if rid in ACTIVE_RUNS: ACTIVE_RUNS[rid]["proc"] = proc
    try:
        out, err = proc.communicate(timeout=timeout)
        code = proc.returncode
        if cancelled(): err = (err or "") + "\n[stopped by user]"
    except subprocess.TimeoutExpired:
        proc.kill(); out, err = proc.communicate(); err = "TIMEOUT"; code = -1
    finally:
        with ACTIVE_RUNS_LOCK:
            if rid in ACTIVE_RUNS: ACTIVE_RUNS[rid]["proc"] = None
    return out or "", err or "", code

# ---------------------------------------------------------------- tools
def tool_shell(a): return run_shell(a["command"], a.get("timeout"))
def tool_read_file(a):
    p = safe_path(a["path"]); return {"path": a["path"], "content": p.read_text(errors="replace")[:60000]}
def tool_write_file(a):
    p = safe_path(a["path"]); p.parent.mkdir(parents=True, exist_ok=True)
    mode = "a" if a.get("append") else "w"
    with open(p, mode) as f: f.write(a["content"])
    return {"path": a["path"], "bytes": p.stat().st_size}
def tool_list_files(a):
    base = safe_path(a.get("path", "."))
    items = []
    for p in sorted(base.rglob("*"))[:500]:
        if ".git" in p.parts: continue
        items.append({"path": str(p.relative_to(workspace())), "dir": p.is_dir(),
                      "bytes": p.stat().st_size if p.is_file() else None})
    return {"items": items}
def tool_search_files(a):
    pat = re.compile(a["pattern"]); hits = []
    for p in workspace().rglob("*"):
        if not p.is_file() or ".git" in p.parts or p.stat().st_size > 2_000_000: continue
        try:
            for i, line in enumerate(p.read_text(errors="ignore").splitlines(), 1):
                if pat.search(line):
                    hits.append({"path": str(p.relative_to(workspace())), "line": i, "text": line[:300]})
                    if len(hits) >= 100: return {"hits": hits}
        except Exception: pass
    return {"hits": hits}
def tool_fetch_url(a):
    req = urllib.request.Request(a["url"], headers={"User-Agent": "MobaAgent/1.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        raw = r.read(2_000_000).decode(errors="replace")
    text = re.sub(r"(?is)<(script|style).*?</\1>", " ", raw)
    text = html.unescape(re.sub(r"(?s)<[^>]+>", " ", text))
    return {"url": a["url"], "text": re.sub(r"\s+", " ", text).strip()[:20000]}
def tool_web_search(a):
    q = urllib.parse.quote_plus(a["query"])
    req = urllib.request.Request(f"https://lite.duckduckgo.com/lite/?q={q}",
                                 headers={"User-Agent": "Mozilla/5.0 MobaAgent"})
    raw = urllib.request.urlopen(req, timeout=30).read().decode(errors="replace")
    results = []
    for m in re.finditer(r'<a[^>]+href="([^"]+)"[^>]*class=.result-link.[^>]*>(.*?)</a>', raw, re.S):
        url = html.unescape(m.group(1))
        if "uddg=" in url: url = urllib.parse.unquote(url.split("uddg=")[1].split("&")[0])
        results.append({"title": html.unescape(re.sub("<[^>]+>", "", m.group(2))).strip(), "url": url})
        if len(results) >= 8: break
    return {"query": a["query"], "results": results}
def parse_when(s):
    s = str(s).strip()
    m = re.fullmatch(r"\+(\d+)([smhd])", s)
    if m: return time.time() + int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    try:
        from zoneinfo import ZoneInfo
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None: dt = dt.replace(tzinfo=ZoneInfo(CONFIG.get("timezone", "Asia/Tokyo")))
        return dt.timestamp()
    except Exception:
        raise ValueError(f"bad time: {s} (use +10m or 2026-12-31T19:00)")
def tool_reminder_create(a, session=None):
    rid = uuid.uuid4().hex[:12]; due = parse_when(a["when"])
    with DB_LOCK, db() as c:
        c.execute("INSERT INTO reminders VALUES(?,?,?,?,?,?,?,?,?,?)",
                  (rid, a["title"], a.get("body", ""), due, a.get("repeat", "none"),
                   a.get("kind", "reminder"), session, 1, None, time.time()))
    emit("reminders_changed", {})
    return {"id": rid, "due": datetime.datetime.fromtimestamp(due).astimezone().isoformat()}
def tool_reminder_list(a):
    with db() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM reminders WHERE enabled=1 ORDER BY due")]
    for r in rows: r["due_iso"] = datetime.datetime.fromtimestamp(r["due"]).astimezone().isoformat()
    return {"reminders": rows}
def tool_reminder_cancel(a):
    with DB_LOCK, db() as c: c.execute("UPDATE reminders SET enabled=0 WHERE id=?", (a["id"],))
    emit("reminders_changed", {}); return {"cancelled": a["id"]}
def tool_task(a):
    act = a.get("action", "list")
    with DB_LOCK, db() as c:
        if act == "create":
            tid = uuid.uuid4().hex[:12]
            c.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?)", (tid, a["title"], "open", a.get("note", ""), time.time(), time.time()))
            return {"id": tid}
        if act == "update":
            c.execute("UPDATE tasks SET state=?, note=COALESCE(?,note), updated=? WHERE id=?",
                      (a.get("state", "open"), a.get("note"), time.time(), a["id"]))
            return {"updated": a["id"]}
        return {"tasks": [dict(r) for r in c.execute("SELECT * FROM tasks ORDER BY updated DESC LIMIT 100")]}
def tool_memory(a):
    base = (HOME / "memory").resolve()
    name = a.get("file", "MEMORY.md")
    if a.get("action") == "list":
        return {"files": [str(p.relative_to(base)) for p in sorted(base.rglob("*.md"))]}
    p = safe_path(name, base)
    if a.get("action") == "write":
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a" if a.get("append", True) else "w") as f: f.write(a["content"])
        return {"written": name, "bytes": p.stat().st_size}
    return {"file": name, "content": p.read_text(errors="replace")[:60000] if p.exists() else ""}
def tool_http(a):
    headers = a.get("headers") or {}
    payload = a.get("json")
    if payload is not None:
        return {"response": http_json(a["url"], payload, timeout=30, headers=headers, method=a.get("method", "POST"))}
    req = urllib.request.Request(a["url"], method=a.get("method", "GET"), headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        return {"status": r.status, "body": r.read(50000).decode(errors="replace")}
def tool_time(a): return {"now": now_iso(), "epoch": time.time()}

def tool_research(a):
    """Deep research: search + fetch top sources, return combined text for synthesis."""
    hits = tool_web_search({"query": a["query"]}).get("results", [])[:4]
    sources = []
    for h in hits:
        try:
            page = tool_fetch_url({"url": h["url"]})
            sources.append({"title": h.get("title", ""), "url": h["url"],
                            "text": page.get("text", "")[:6000]})
        except Exception as e:
            sources.append({"title": h.get("title", ""), "url": h["url"], "error": str(e)})
    return {"query": a["query"], "sources": sources,
            "note": "Synthesize an answer citing these source URLs."}

DELEGATE_DEPTH = threading.local()
EVENT_SESSION = threading.local()
ACTIVE_RUNS = {}          # run_id -> {"session":..., "cancel": Event, "proc": Popen|None}
ACTIVE_RUNS_LOCK = threading.Lock()
def current_cancel():
    rid = getattr(EVENT_SESSION, "run", None)
    with ACTIVE_RUNS_LOCK:
        info = ACTIVE_RUNS.get(rid)
    return info["cancel"] if info else None
def cancelled():
    ev = current_cancel()
    return bool(ev and ev.is_set())
SESSION_LOCKS = {}
SESSION_LOCKS_GUARD = threading.Lock()
def session_lock(sid):
    with SESSION_LOCKS_GUARD:
        return SESSION_LOCKS.setdefault(sid, threading.Lock())
def tool_delegate(a):
    """Subagent: run a nested agent in its own session and return its final answer."""
    depth = getattr(DELEGATE_DEPTH, "n", 0)
    if depth >= 1:
        return {"error": "delegate depth limit (subagents cannot delegate further)"}
    sid = ensure_session("サブエージェント: " + a["task"][:40])
    DELEGATE_DEPTH.n = depth + 1
    try:
        final = run_agent(sid, a["task"], uuid.uuid4().hex[:12], record_user=True)
    finally:
        DELEGATE_DEPTH.n = depth
    return {"subagent_session": sid, "result": final}

def tool_feed_post(a):
    pid = uuid.uuid4().hex[:12]
    with DB_LOCK, db() as c:
        c.execute("INSERT INTO feed_posts VALUES(?,?,?,?)", (pid, a["title"], a["body"], time.time()))
    emit("feed_changed", {}); return {"id": pid}

def tool_idea_add(a):
    iid = uuid.uuid4().hex[:12]
    with DB_LOCK, db() as c:
        c.execute("INSERT INTO ideas VALUES(?,?,?,?,?)", (iid, a["title"], a.get("body", ""), "open", time.time()))
    emit("ideas_changed", {}); return {"id": iid}

def ollama_once(prompt):
    content, _ = ollama_chat([{"role": "system", "content": system_prompt()},
                              {"role": "user", "content": prompt}], tools=False)
    return content


TOOLS = {
    "shell": (tool_shell, "Run a shell command in the sandbox workspace (/workspace). Anything executable here: build, test, git, python, etc.",
              {"command": {"type": "string"}, "timeout": {"type": "integer"}}, ["command"]),
    "read_file": (tool_read_file, "Read a file in the workspace.", {"path": {"type": "string"}}, ["path"]),
    "write_file": (tool_write_file, "Write/append a file in the workspace.",
                   {"path": {"type": "string"}, "content": {"type": "string"}, "append": {"type": "boolean"}}, ["path", "content"]),
    "list_files": (tool_list_files, "List workspace files.", {"path": {"type": "string"}}, []),
    "search_files": (tool_search_files, "Regex-search workspace files.", {"pattern": {"type": "string"}}, ["pattern"]),
    "fetch_url": (tool_fetch_url, "Fetch a web page as text (no API key).", {"url": {"type": "string"}}, ["url"]),
    "web_search": (tool_web_search, "Web search (no API key).", {"query": {"type": "string"}}, ["query"]),
    "reminder_create": (tool_reminder_create, "Create reminder or scheduled agent run. when: +10m/+2h or ISO datetime. repeat: none|daily|weekly|interval:SECONDS. kind: reminder|agent (agent runs body as a prompt).",
                        {"title": {"type": "string"}, "body": {"type": "string"}, "when": {"type": "string"},
                         "repeat": {"type": "string"}, "kind": {"type": "string"}}, ["title", "when"]),
    "reminder_list": (tool_reminder_list, "List reminders.", {}, []),
    "reminder_cancel": (tool_reminder_cancel, "Cancel a reminder by id.", {"id": {"type": "string"}}, ["id"]),
    "task": (tool_task, "Manage tracked tasks/goals. action: create|list|update.",
             {"action": {"type": "string"}, "title": {"type": "string"}, "id": {"type": "string"},
              "state": {"type": "string"}, "note": {"type": "string"}}, ["action"]),
    "memory": (tool_memory, "Read/write long-term memory markdown (MEMORY.md, topics/*.md). action: read|write|list.",
               {"action": {"type": "string"}, "file": {"type": "string"}, "content": {"type": "string"},
                "append": {"type": "boolean"}}, ["action"]),
    "http_request": (tool_http, "Generic HTTP request to a user-supplied endpoint (own relay/webhook; no bundled third-party APIs).",
                     {"url": {"type": "string"}, "method": {"type": "string"}, "json": {"type": "object"},
                      "headers": {"type": "object"}}, ["url"]),
    "current_time": (tool_time, "Current date/time.", {}, []),
    "research": (tool_research, "Deep research: web search + fetch top sources for synthesis with citations.",
                 {"query": {"type": "string"}}, ["query"]),
    "delegate": (tool_delegate, "Delegate a self-contained task to a subagent in its own session; returns its final answer.",
                 {"task": {"type": "string"}}, ["task"]),
    "feed_post": (tool_feed_post, "Publish a post to the user's Feed tab.",
                  {"title": {"type": "string"}, "body": {"type": "string"}}, ["title", "body"]),
    "idea_add": (tool_idea_add, "Add an idea card to the Ideas tab for the user to run or dismiss.",
                 {"title": {"type": "string"}, "body": {"type": "string"}}, ["title"]),
}
MUTATING = {"shell", "write_file", "http_request", "reminder_create", "reminder_cancel"}

def tool_schemas():
    return [{"type": "function", "function": {"name": n, "description": d,
             "parameters": {"type": "object", "properties": props, "required": req}}}
            for n, (_, d, props, req) in TOOLS.items()]

# ---------------------------------------------------------------- approvals
APPROVAL_EVENTS = {}

def needs_approval(name, args):
    mode = CONFIG.get("approval_mode", "ask_dangerous")
    if mode == "auto": return False
    if mode == "ask_all": return name in MUTATING
    if name == "shell" and DANGEROUS.search(args.get("command", "")): return True
    if name == "http_request": return True
    return False

def wait_approval(run_id, name, args):
    aid = uuid.uuid4().hex[:12]
    with DB_LOCK, db() as c:
        c.execute("INSERT INTO approvals VALUES(?,?,?,?,?,?,?)",
                  (aid, run_id, name, json.dumps(args, ensure_ascii=False), "pending", time.time(), None))
    ev = threading.Event(); APPROVAL_EVENTS[aid] = ev
    emit("approval", {"id": aid, "tool": name, "args": args})
    notify("承認待ち", f"{name}: {json.dumps(args, ensure_ascii=False)[:200]}")
    ev.wait(timeout=600)
    with db() as c:
        row = c.execute("SELECT state FROM approvals WHERE id=?", (aid,)).fetchone()
    APPROVAL_EVENTS.pop(aid, None)
    return row and row["state"] == "approved"

# ---------------------------------------------------------------- agent loop
def system_prompt():
    parts = [f"You are {CONFIG.get('agent_name','MobaAgent')}, a personal agent running on the user's own PC. "
             f"Now: {now_iso()} ({CONFIG.get('timezone')}). Model: {CONFIG.get('model')} via Ollama. "
             "You can execute code in a sandbox workspace, manage files, memory, reminders and tasks via tools. "
             "Use tools instead of describing what you would do. Verify results (run tests, read back files) before claiming success. "
             "Reply in the user's language (Japanese by default), terse and concrete. Never invent results."]
    for name, cap in (("SOUL.md", 3000), ("USER.md", 3000), ("MEMORY.md", 24000)):
        p = HOME / "memory" / name
        if p.exists() and p.read_text(errors="replace").strip():
            parts.append(f"\n--- {name} ---\n" + p.read_text(errors="replace")[:cap])
    skills = HOME / "memory" / "skills"
    if skills.exists():
        names = [p.parent.name for p in skills.rglob("SKILL.md")]
        if names: parts.append("\nAvailable skill playbooks (read via memory tool file=skills/<name>/SKILL.md): " + ", ".join(sorted(names)))
    return "\n".join(parts)

def add_message(session, role, content, meta=None):
    mid = uuid.uuid4().hex
    with DB_LOCK, db() as c:
        c.execute("INSERT INTO messages VALUES(?,?,?,?,?,?)",
                  (mid, session, role, content, json.dumps(meta or {}, ensure_ascii=False), time.time()))
        c.execute("UPDATE sessions SET updated=? WHERE id=?", (time.time(), session))
    return mid

def history(session, limit=60):
    with db() as c:
        rows = c.execute("SELECT role, content FROM messages WHERE session=? AND role IN ('user','assistant') "
                         "ORDER BY created DESC LIMIT ?", (session, limit)).fetchall()
    return [{"role": r["role"], "content": r["content"]} for r in reversed(rows)]

def ollama_chat(messages, tools=True):
    payload = {"model": CONFIG["model"], "messages": messages, "stream": True,
               "think": bool(CONFIG.get("think", True) or CONFIG.get("show_thinking", True)),
               "options": {"temperature": CONFIG.get("temperature", 0.6), "num_ctx": CONFIG.get("num_ctx", 32768)}}
    if tools: payload["tools"] = tool_schemas()
    req = urllib.request.Request(CONFIG["ollama_url"].rstrip("/") + "/api/chat",
        data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    content, tool_calls = "", []
    with urllib.request.urlopen(req, timeout=900) as r:
        for line in r:
            if cancelled(): break
            if not line.strip(): continue
            chunk = json.loads(line)
            msg = chunk.get("message") or {}
            if msg.get("thinking"):
                emit("thinking", {"text": msg["thinking"],
                                  "session": getattr(EVENT_SESSION, "id", None)})
            if msg.get("content"):
                content += msg["content"]
                emit("delta", {"text": msg["content"], "session": getattr(EVENT_SESSION, "id", None)})
            if msg.get("tool_calls"): tool_calls.extend(msg["tool_calls"])
            if chunk.get("done"): break
    return content, tool_calls

def run_agent(session, user_text, run_id=None, attachments=None, record_user=True):
    with session_lock(session):
        return _run_agent_locked(session, user_text, run_id, attachments, record_user)

def _run_agent_locked(session, user_text, run_id=None, attachments=None, record_user=True):
    EVENT_SESSION.id = session
    run_id = run_id or uuid.uuid4().hex[:12]
    EVENT_SESSION.run = run_id
    with ACTIVE_RUNS_LOCK:
        ACTIVE_RUNS[run_id] = {"session": session, "cancel": threading.Event(), "proc": None}
    with DB_LOCK, db() as c:
        c.execute("INSERT OR REPLACE INTO runs VALUES(?,?,?,?,?)", (run_id, session, "running", time.time(), None))
    if record_user:
        add_message(session, "user", user_text)
        with DB_LOCK, db() as c:
            row = c.execute("SELECT title FROM sessions WHERE id=?", (session,)).fetchone()
            if row and row["title"] in ("新しいチャット", "メイン", ""):
                c.execute("UPDATE sessions SET title=? WHERE id=?",
                          (user_text.strip().splitlines()[0][:40] or "新しいチャット", session))
    emit("run_started", {"run": run_id, "session": session})
    messages = [{"role": "system", "content": system_prompt()}] + history(session)
    if attachments:
        images, notes = [], []
        for rel in attachments:
            try:
                fp = safe_path(rel, (HOME / "workspace").resolve())
            except Exception:
                continue
            if not fp.exists():
                continue
            if fp.suffix.lower() in (".png", ".jpg", ".jpeg", ".gif", ".webp") and fp.stat().st_size < 8_000_000:
                images.append(base64.b64encode(fp.read_bytes()).decode())
            else:
                notes.append(f"[添付ファイル: {rel} ({fp.stat().st_size} bytes) — read_fileで読める]")
        if notes and messages and messages[-1]["role"] == "user":
            messages[-1]["content"] += "\n" + "\n".join(notes)
        if images and messages and messages[-1]["role"] == "user":
            messages[-1]["images"] = images
    final = ""
    try:
        for step in range(int(CONFIG.get("max_tool_steps", 24))):
            content, tool_calls = ollama_chat(messages)
            if content: final = content
            if cancelled():
                final = (content + "\n[停止した]").strip(); break
            if not tool_calls:
                break
            messages.append({"role": "assistant", "content": content, "tool_calls": tool_calls})
            for call in tool_calls:
                fn = call.get("function") or {}
                name, args = fn.get("name", ""), fn.get("arguments") or {}
                if isinstance(args, str):
                    try: args = json.loads(args)
                    except Exception: args = {}
                if cancelled():
                    result = {"error": "stopped by user"}
                    messages.append({"role": "tool", "content": json.dumps(result)})
                    continue
                emit("tool_call", {"run": run_id, "session": session, "tool": name, "args": args})
                if name not in TOOLS:
                    result = {"error": f"unknown tool {name}"}
                elif needs_approval(name, args) and not wait_approval(run_id, name, args):
                    result = {"error": "user denied this tool call"}
                else:
                    try:
                        func = TOOLS[name][0]
                        result = func(args, session) if name == "reminder_create" else func(args)
                    except Exception as e:
                        result = {"error": f"{type(e).__name__}: {e}"}
                emit("tool_result", {"run": run_id, "session": session, "tool": name,
                                     "result": json.dumps(result, ensure_ascii=False)[:4000]})
                add_message(session, "tool", json.dumps({"tool": name, "args": args, "result": result},
                                                        ensure_ascii=False)[:20000])
                messages.append({"role": "tool", "content": json.dumps(result, ensure_ascii=False)[:30000]})
        else:
            final = (final + "\n[tool step limit reached]").strip()
    except Exception as e:
        final = f"エラー: {type(e).__name__}: {e}\nOllama ({CONFIG['ollama_url']}, model={CONFIG['model']}) を確認してください。"
        emit("error", {"run": run_id, "error": str(e)})
    if cancelled() and "停止" not in final:
        final = (final + "\n[停止した]").strip()
    add_message(session, "assistant", final)
    with DB_LOCK, db() as c:
        c.execute("UPDATE runs SET state=?, finished=? WHERE id=?",
                  ("stopped" if cancelled() else "done", time.time(), run_id))
    with ACTIVE_RUNS_LOCK:
        ACTIVE_RUNS.pop(run_id, None)
    emit("run_done", {"run": run_id, "session": session, "text": final})
    return final

# ---------------------------------------------------------------- scheduler
def next_due(due, repeat):
    if repeat == "daily": return due + 86400
    if repeat == "weekly": return due + 604800
    if repeat and repeat.startswith("interval:"):
        return due + max(10, int(repeat.split(":")[1]))
    return None

def scheduler_loop():
    while True:
        time.sleep(5)
        try:
            now = time.time()
            with db() as c:
                due_rows = [dict(r) for r in c.execute(
                    "SELECT * FROM reminders WHERE enabled=1 AND due<=? ORDER BY due", (now,))]
            for r in due_rows:
                nd = next_due(r["due"], r["repeat"])
                with DB_LOCK, db() as c:
                    if nd: c.execute("UPDATE reminders SET due=?, last_fired=? WHERE id=?", (nd, now, r["id"]))
                    else: c.execute("UPDATE reminders SET enabled=0, last_fired=? WHERE id=?", (now, r["id"]))
                emit("reminders_changed", {})
                if r["kind"] == "agent":
                    session = r["session"] or ensure_session("定期実行")
                    threading.Thread(target=run_agent, args=(session, r["body"] or r["title"]), daemon=True).start()
                    notify("定期実行を開始", r["title"])
                else:
                    session = r["session"] or ensure_session("リマインダー")
                    add_message(session, "assistant", f"⏰ {r['title']}" + (f"\n{r['body']}" if r["body"] else ""))
                    emit("reminder_fired", {"id": r["id"], "title": r["title"], "body": r["body"], "session": session})
                    notify(f"⏰ {r['title']}", r["body"] or "")
        except Exception as e:
            print("scheduler:", e, file=sys.stderr)

def ensure_session(title):
    with db() as c:
        row = c.execute("SELECT id FROM sessions WHERE title=? ORDER BY created LIMIT 1", (title,)).fetchone()
    if row: return row["id"]
    sid = uuid.uuid4().hex[:12]
    with DB_LOCK, db() as c:
        c.execute("INSERT INTO sessions VALUES(?,?,?,?)", (sid, title, time.time(), time.time()))
    return sid

# ---------------------------------------------------------------- HTTP API
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def send_json(self, obj, code=200, extra=None):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)
    def body_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}") if n else {}
    def authed(self):
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer ") and hmac.compare_digest(auth[7:], TOKEN): return True
        cookie = self.headers.get("Cookie", "")
        m = re.search(r"moba_token=([^;]+)", cookie)
        return bool(m and hmac.compare_digest(urllib.parse.unquote(m.group(1)), TOKEN))

    def do_GET(self):
        u = urllib.parse.urlparse(self.path); path = u.path
        if path == "/api/health":
            return self.send_json({"ok": True, "version": VERSION, "model": CONFIG["model"],
                                   "ollama_url": CONFIG["ollama_url"], "backend": CONFIG["sandbox_backend"],
                                   "kvm": pathlib.Path("/dev/kvm").exists()})
        if path.startswith("/spaces/"):
            if not self.authed():
                return self.send_json({"error": "unauthorized"}, 401)
            try:
                fp = safe_path(path[len("/spaces/"):], (HOME / "workspace" / "spaces").resolve())
            except Exception:
                return self.send_json({"error": "bad path"}, 400)
            if fp.is_dir(): fp = fp / "index.html"
            if not fp.exists():
                return self.send_json({"error": "not found"}, 404)
            data = fp.read_bytes()
            ctype = {".html": "text/html; charset=utf-8", ".js": "text/javascript",
                     ".css": "text/css", ".json": "application/json",
                     ".png": "image/png", ".svg": "image/svg+xml"}.get(fp.suffix.lower(),
                     "application/octet-stream")
            self.send_response(200); self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data))); self.end_headers()
            self.wfile.write(data); return
        if path.startswith("/api/") and not self.authed():
            return self.send_json({"error": "unauthorized"}, 401)
        try:
            if path == "/api/events": return self.sse()
            if path == "/api/sessions":
                with db() as c:
                    return self.send_json({"sessions": [dict(r) for r in c.execute(
                        "SELECT * FROM sessions ORDER BY updated DESC")]})
            if path == "/api/messages":
                sid = urllib.parse.parse_qs(u.query)["session"][0]
                with db() as c:
                    rows = [dict(r) for r in c.execute(
                        "SELECT * FROM messages WHERE session=? ORDER BY created", (sid,))]
                return self.send_json({"messages": rows})
            if path == "/api/activity":
                with db() as c:
                    runs = [dict(r) for r in c.execute(
                        "SELECT r.*, s.title AS session_title FROM runs r "
                        "LEFT JOIN sessions s ON s.id=r.session ORDER BY r.created DESC LIMIT 50")]
                    out = []
                    for r in runs:
                        end = r["finished"] or time.time()
                        msgs = [dict(m) for m in c.execute(
                            "SELECT role, content, created FROM messages WHERE session=? "
                            "AND created>=? AND created<=? ORDER BY created",
                            (r["session"], r["created"] - 1, end + 1))]
                        user = next((m["content"] for m in msgs if m["role"] == "user"), "")
                        steps = []
                        for m in msgs:
                            if m["role"] != "tool": continue
                            try: t = json.loads(m["content"])
                            except Exception: continue
                            res = t.get("result") or {}
                            steps.append({"tool": t.get("tool", ""), "args": t.get("args") or {},
                                          "ok": not (isinstance(res, dict) and res.get("error")),
                                          "result": json.dumps(res, ensure_ascii=False)[:2000],
                                          "created": m["created"]})
                        final = next((m["content"] for m in reversed(msgs)
                                      if m["role"] == "assistant"), "")
                        out.append({"id": r["id"], "session": r["session"],
                                    "session_title": r["session_title"] or "",
                                    "state": r["state"], "started": r["created"],
                                    "finished": r["finished"], "user": user[:300],
                                    "final": final[:300], "steps": steps})
                return self.send_json({"runs": out,
                                       "running": any(r["state"] == "running" for r in out)})

            if path == "/api/feed":
                with db() as c:
                    return self.send_json({"posts": [dict(r) for r in c.execute(
                        "SELECT * FROM feed_posts ORDER BY created DESC LIMIT 100")],
                        "brief": CONFIG.get("feed_brief", "")})
            if path == "/api/ideas":
                with db() as c:
                    return self.send_json({"ideas": [dict(r) for r in c.execute(
                        "SELECT * FROM ideas WHERE state='open' ORDER BY created DESC LIMIT 100")]})
            if path == "/api/search":
                q = urllib.parse.parse_qs(u.query).get("q", [""])[0]
                with db() as c:
                    msgs = [dict(r) for r in c.execute(
                        "SELECT m.session, m.role, m.content, m.created, s.title AS session_title "
                        "FROM messages m LEFT JOIN sessions s ON s.id=m.session "
                        "WHERE m.content LIKE ? ORDER BY m.created DESC LIMIT 50", (f"%{q}%",))]
                mem = []
                base = HOME / "memory"
                if base.exists() and q:
                    for fp in base.rglob("*.md"):
                        try: text = fp.read_text(errors="replace")
                        except Exception: continue
                        i = text.lower().find(q.lower())
                        if i >= 0:
                            mem.append({"file": str(fp.relative_to(base)),
                                        "excerpt": text[max(0, i - 80):i + 160]})
                return self.send_json({"messages": msgs, "memory": mem[:20]})
            if path == "/api/memory":
                base = (HOME / "memory").resolve()
                q = urllib.parse.parse_qs(u.query)
                if "file" in q:
                    fp = safe_path(q["file"][0], base)
                    return self.send_json({"file": q["file"][0],
                        "content": fp.read_text(errors="replace") if fp.exists() else ""})
                return self.send_json({"files": [str(x.relative_to(base))
                    for x in sorted(base.rglob("*.md"))] if base.exists() else []})
            if path == "/api/spaces":
                base = HOME / "workspace" / "spaces"
                items = []
                if base.exists():
                    for fp in sorted(base.rglob("*.html")):
                        items.append({"name": str(fp.relative_to(base)),
                                      "url": "/spaces/" + str(fp.relative_to(base))})
                return self.send_json({"spaces": items})
            if path == "/api/download":
                rel = urllib.parse.parse_qs(u.query)["path"][0]
                fp = safe_path(rel, (HOME / "workspace").resolve())
                if not fp.exists() or not fp.is_file():
                    return self.send_json({"error": "not found"}, 404)
                data = fp.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition",
                                 f'attachment; filename="{fp.name}"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers(); self.wfile.write(data); return
            if path == "/api/export":
                import io, zipfile as _zf
                buf = io.BytesIO()
                with _zf.ZipFile(buf, "w", _zf.ZIP_DEFLATED) as z:
                    for sub in ("memory", "workspace"):
                        base = HOME / sub
                        if base.exists():
                            for fp in base.rglob("*"):
                                if fp.is_file() and fp.stat().st_size < 50_000_000:
                                    z.write(fp, f"{sub}/{fp.relative_to(base)}")
                    if (HOME / "moba.db").exists():
                        z.write(HOME / "moba.db", "moba.db")
                    if (HOME / "config.json").exists():
                        z.write(HOME / "config.json", "config.json")
                data = buf.getvalue()
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition",
                                 'attachment; filename="mobaagent-export.zip"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers(); self.wfile.write(data); return
            if path == "/api/reminders": return self.send_json(tool_reminder_list({}))
            if path == "/api/tasks": return self.send_json(tool_task({"action": "list"}))
            if path == "/api/approvals":
                with db() as c:
                    return self.send_json({"approvals": [dict(r) for r in c.execute(
                        "SELECT * FROM approvals WHERE state='pending' ORDER BY created")]})
            if path == "/api/settings":
                return self.send_json({"settings": {k: CONFIG[k] for k in DEFAULT_CONFIG}})
            if path == "/api/models":
                data = http_json(CONFIG["ollama_url"].rstrip("/") + "/api/tags", timeout=10)
                return self.send_json({"models": [m["name"] for m in data.get("models", [])],
                                       "current": CONFIG["model"]})
            if path == "/api/files":
                rel = urllib.parse.parse_qs(u.query).get("path", ["."])[0]
                return self.send_json(tool_list_files({"path": rel}))
            if path == "/api/file":
                rel = urllib.parse.parse_qs(u.query)["path"][0]
                return self.send_json(tool_read_file({"path": rel}))
            return self.static(path)
        except Exception as e:
            return self.send_json({"error": f"{type(e).__name__}: {e}"}, 500)

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        try:
            if path == "/api/login":
                data = self.body_json()
                if hmac.compare_digest(str(data.get("token", "")), TOKEN):
                    return self.send_json({"ok": True}, extra={
                        "Set-Cookie": f"moba_token={urllib.parse.quote(TOKEN)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=2592000"})
                return self.send_json({"error": "bad token"}, 401)
            if not self.authed(): return self.send_json({"error": "unauthorized"}, 401)
            if path == "/api/import": return self.import_upload()
            if path == "/api/upload": return self.upload_file()
            data = self.body_json()
            if path == "/api/sessions":
                sid = uuid.uuid4().hex[:12]
                with DB_LOCK, db() as c:
                    c.execute("INSERT INTO sessions VALUES(?,?,?,?)",
                              (sid, data.get("title") or "新しいチャット", time.time(), time.time()))
                return self.send_json({"id": sid})
            if path == "/api/sessions/delete":
                with DB_LOCK, db() as c:
                    c.execute("DELETE FROM messages WHERE session=?", (data["id"],))
                    cur = c.execute("DELETE FROM sessions WHERE id=?", (data["id"],))
                return self.send_json({"ok": True, "deleted": cur.rowcount})
            if path == "/api/sessions/rename":
                with DB_LOCK, db() as c:
                    c.execute("UPDATE sessions SET title=? WHERE id=?",
                              (str(data.get("title") or "無題")[:120], data["id"]))
                return self.send_json({"ok": True})

            if path == "/api/feed/generate":
                def gen_feed():
                    try:
                        brief = CONFIG.get("feed_brief", "")
                        text = ollama_once(
                            "フィード記事を1本書いて。指示: " + brief +
                            "\n形式: 1行目にタイトル、空行のあと本文（300〜600字）。前置き不要。")
                        lines = text.strip().split("\n", 1)
                        title = lines[0].lstrip("# ").strip()[:120] or "フィード"
                        body = lines[1].strip() if len(lines) > 1 else text
                        tool_feed_post({"title": title, "body": body})
                        notify("フィード更新", title)
                    except Exception as e:
                        emit("feed_changed", {"error": str(e)})
                threading.Thread(target=gen_feed, daemon=True).start()
                return self.send_json({"ok": True, "started": True})
            if path == "/api/feed/delete":
                with DB_LOCK, db() as c:
                    c.execute("DELETE FROM feed_posts WHERE id=?", (data["id"],))
                return self.send_json({"ok": True})
            if path == "/api/ideas/generate":
                def gen_ideas():
                    try:
                        text = ollama_once(
                            "ユーザーのために作れるもの・やれることのアイデアを3つ提案して。"
                            "各行を「タイトル | 説明」の形式で3行だけ。前置き不要。")
                        for line in text.strip().splitlines():
                            if "|" in line:
                                title, body = [x.strip() for x in line.split("|", 1)]
                                if title: tool_idea_add({"title": title[:120], "body": body})
                        emit("ideas_changed", {})
                    except Exception as e:
                        emit("ideas_changed", {"error": str(e)})
                threading.Thread(target=gen_ideas, daemon=True).start()
                return self.send_json({"ok": True, "started": True})
            if path == "/api/ideas/dismiss":
                with DB_LOCK, db() as c:
                    c.execute("UPDATE ideas SET state='dismissed' WHERE id=?", (data["id"],))
                return self.send_json({"ok": True})
            if path == "/api/ideas/run":
                with db() as c:
                    row = c.execute("SELECT * FROM ideas WHERE id=?", (data["id"],)).fetchone()
                if not row: return self.send_json({"error": "not found"}, 404)
                sid = ensure_session(row["title"][:60])
                prompt = f"このアイデアを実行して: {row['title']}\n{row['body']}"
                threading.Thread(target=run_agent, args=(sid, prompt, uuid.uuid4().hex[:12]),
                                 daemon=True).start()
                with DB_LOCK, db() as c:
                    c.execute("UPDATE ideas SET state='running' WHERE id=?", (data["id"],))
                return self.send_json({"ok": True, "session": sid})
            if path == "/api/goals/entries":
                if data.get("action") == "add":
                    eid = uuid.uuid4().hex[:12]
                    with DB_LOCK, db() as c:
                        c.execute("INSERT INTO goal_entries VALUES(?,?,?,?)",
                                  (eid, data["goal"], data["body"], time.time()))
                    return self.send_json({"id": eid})
                with db() as c:
                    return self.send_json({"entries": [dict(r) for r in c.execute(
                        "SELECT * FROM goal_entries WHERE goal=? ORDER BY created DESC",
                        (data["goal"],))]})
            if path == "/api/memory/save":
                fp = safe_path(data["file"], (HOME / "memory").resolve())
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text(data["content"])
                return self.send_json({"ok": True})
            if path == "/api/memory/delete":
                fp = safe_path(data["file"], (HOME / "memory").resolve())
                if fp.exists(): fp.unlink()
                return self.send_json({"ok": True})
            if path == "/api/stop":
                stopped = []
                with ACTIVE_RUNS_LOCK:
                    for rid, info in list(ACTIVE_RUNS.items()):
                        if data.get("session") and info["session"] != data["session"]:
                            continue
                        info["cancel"].set()
                        if info.get("proc"):
                            try: info["proc"].kill()
                            except Exception: pass
                        stopped.append(rid)
                return self.send_json({"ok": True, "stopped": stopped})
            if path == "/api/chat":
                sid = data.get("session") or ensure_session("メイン")
                run_id = uuid.uuid4().hex[:12]
                threading.Thread(target=run_agent,
                                 args=(sid, data["text"], run_id, data.get("attachments") or []),
                                 daemon=True).start()
                return self.send_json({"run": run_id, "session": sid})
            if path == "/api/approvals/decide":
                with DB_LOCK, db() as c:
                    c.execute("UPDATE approvals SET state=?, decided=? WHERE id=?",
                              ("approved" if data.get("approve") else "denied", time.time(), data["id"]))
                ev = APPROVAL_EVENTS.get(data["id"])
                if ev: ev.set()
                emit("approval_decided", {"id": data["id"]})
                return self.send_json({"ok": True})
            if path == "/api/reminders":
                return self.send_json(tool_reminder_create(data, data.get("session")))
            if path == "/api/reminders/cancel":
                return self.send_json(tool_reminder_cancel(data))
            if path == "/api/tasks":
                return self.send_json(tool_task(data))
            if path == "/api/settings":
                for k, v in data.items():
                    if k in DEFAULT_CONFIG: CONFIG[k] = v
                save_config(); emit("settings_changed", {})
                return self.send_json({"settings": {k: CONFIG[k] for k in DEFAULT_CONFIG}})
            if path == "/api/test-ollama":
                data2 = http_json(CONFIG["ollama_url"].rstrip("/") + "/api/tags", timeout=10)
                names = [m["name"] for m in data2.get("models", [])]
                return self.send_json({"ok": CONFIG["model"] in names, "models": names})
            return self.send_json({"error": "not found"}, 404)
        except Exception as e:
            return self.send_json({"error": f"{type(e).__name__}: {e}"}, 500)


    def upload_file(self):
        n = int(self.headers.get("Content-Length") or 0)
        name = pathlib.Path(urllib.parse.unquote(self.headers.get("X-Filename", "upload.bin"))).name
        if n <= 0 or n > 100 * 1024 * 1024:
            return self.send_json({"error": "bad upload size"}, 400)
        dest_dir = HOME / "workspace" / "user"
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / name
        if dest.exists():
            dest = dest_dir / (dest.stem + "-" + uuid.uuid4().hex[:6] + dest.suffix)
        remaining = n
        with open(dest, "wb") as f:
            while remaining > 0:
                chunk = self.rfile.read(min(1024 * 1024, remaining))
                if not chunk: break
                f.write(chunk); remaining -= len(chunk)
        return self.send_json({"ok": True, "path": "user/" + dest.name, "bytes": dest.stat().st_size})

    def import_upload(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > 4 * 1024 * 1024 * 1024:
            return self.send_json({"error": "bad upload size"}, 400)
        tmp = HOME / "import-upload.zip"
        remaining = n
        with open(tmp, "wb") as f:
            while remaining > 0:
                chunk = self.rfile.read(min(1024 * 1024, remaining))
                if not chunk: break
                f.write(chunk); remaining -= len(chunk)
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
        from importer import import_zip
        try:
            report = import_zip(tmp, HOME)
        finally:
            tmp.unlink(missing_ok=True)
        emit("import_done", report)
        notify("インポート完了", f"セッション{report['sessions_imported']}件 / メッセージ{report['messages_imported']}件 / "
               f"記憶{report['memory_files']}ファイル / ワークスペース{report['workspace_files']}ファイル")
        return self.send_json({"ok": True, "report": report})

    def sse(self):
        q = queue.Queue(maxsize=1000)
        with SUB_LOCK: SUBSCRIBERS.append(q)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        try:
            self.wfile.write(b": connected\n\n"); self.wfile.flush()
            while True:
                try: msg = q.get(timeout=25)
                except queue.Empty:
                    self.wfile.write(b": ping\n\n"); self.wfile.flush(); continue
                self.wfile.write(f"event: {msg['event']}\ndata: {json.dumps(msg['data'], ensure_ascii=False)}\n\n".encode())
                self.wfile.flush()
        except Exception:
            pass
        finally:
            with SUB_LOCK:
                if q in SUBSCRIBERS: SUBSCRIBERS.remove(q)

    def static(self, path):
        if path == "/": path = "/index.html"
        p = (CLIENT_DIR / path.lstrip("/")).resolve()
        if CLIENT_DIR.resolve() not in p.parents and p != CLIENT_DIR.resolve():
            return self.send_json({"error": "not found"}, 404)
        if not p.is_file(): return self.send_json({"error": "not found"}, 404)
        types = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
                  ".css": "text/css; charset=utf-8", ".json": "application/json",
                  ".webmanifest": "application/manifest+json", ".svg": "image/svg+xml", ".png": "image/png"}
        body = p.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", types.get(p.suffix, "application/octet-stream"))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)

def main():
    global HOME, CONFIG, TOKEN
    ap = argparse.ArgumentParser()
    ap.add_argument("--home", default=str(HOME)); ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    HOME = pathlib.Path(args.home).expanduser().resolve()
    CONFIG = load_config(); TOKEN = get_token()
    init_db(); ensure_session("メイン")
    threading.Thread(target=scheduler_loop, daemon=True).start()
    print(f"MobaAgent {VERSION} http://{args.host}:{args.port} home={HOME} model={CONFIG['model']} "
          f"ollama={CONFIG['ollama_url']} sandbox={CONFIG['sandbox_backend']}", flush=True)
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()

if __name__ == "__main__":
    main()
