#!/usr/bin/env python3
"""MobaAgent server: self-hosted personal agent (Ollama + tools + sandbox + reminders).

Stdlib only. Run: python3 moba_agent.py [--home DIR] [--port 8765] [--host 0.0.0.0]
Config: <home>/config.json (created with defaults), token: <home>/token.txt
"""
import argparse, base64, datetime, hashlib, hmac, html, json, os, pathlib, queue, re
import secrets, shutil, sqlite3, subprocess, sys, threading, time, urllib.parse, urllib.request, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.0.0"
HOME = pathlib.Path(os.environ.get("MOBA_HOME", pathlib.Path(__file__).resolve().parent.parent / "agent_home"))
CLIENT_DIR = pathlib.Path(__file__).resolve().parent.parent / "client"

DEFAULT_CONFIG = {
    "ollama_url": "http://127.0.0.1:11434",
    "model": "qwen3.8:27b",
    "temperature": 0.6,
    "num_ctx": 32768,
    "think": False,
    "approval_mode": "ask_dangerous",   # auto | ask_dangerous | ask_all
    "sandbox_backend": "bwrap",          # bwrap | docker | host
    "sandbox_network": True,
    "shell_timeout": 120,
    "max_tool_steps": 24,
    "webhook_url": "",                   # generic notify webhook (user-supplied; e.g. own relay)
    "timezone": "Asia/Tokyo",
    "agent_name": "MobaAgent",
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
        args = ["bwrap", "--die-with-parent", "--unshare-all"]
        if CONFIG.get("sandbox_network"): args.append("--share-net")
        for d in ("/usr", "/etc"):
            if pathlib.Path(d).exists(): args += ["--ro-bind", d, d]
        args += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                 "--symlink", "usr/bin", "/bin", "--symlink", "usr/sbin", "/sbin",
                 "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
                 "--bind", str(ws), "/workspace", "--chdir", "/workspace",
                 "--setenv", "HOME", "/workspace", "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
                 "/bin/bash", "-lc", command]
        # some hosts forbid mounting proc/dev in user namespaces; retry minimal
        probe = subprocess.run(args, cwd=str(ws), capture_output=True, text=True, timeout=timeout)
        if probe.returncode != 0 and probe.stderr.startswith("bwrap:"):
            args = [a for a in args if a not in ("--proc", "/proc", "--dev", "/dev")]
            # --dev /dev removed above leaves no /dev; add tmpfs dev
            args[args.index("--tmpfs"):args.index("--tmpfs")] = ["--tmpfs", "/dev"]
        else:
            cap = 20000
            return {"backend": "bwrap", "exit_code": probe.returncode,
                    "seconds": round(time.time() - started, 2),
                    "stdout": probe.stdout[-cap:], "stderr": probe.stderr[-cap:]}
    elif backend == "docker" and shutil.which("docker"):
        args = ["docker", "run", "--rm", "-v", f"{ws}:/workspace", "-w", "/workspace",
                "--memory", "4g", "--cpus", "4"] + ([] if CONFIG.get("sandbox_network") else ["--network", "none"]) + \
               ["ubuntu:24.04", "bash", "-lc", command]
    else:
        backend = "host"
        args = ["/bin/bash", "-lc", command]
    started = time.time()
    try:
        p = subprocess.run(args, cwd=str(ws), capture_output=True, text=True, timeout=timeout)
        out, err, code = p.stdout, p.stderr, p.returncode
    except subprocess.TimeoutExpired as e:
        out, err, code = (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or ""), "TIMEOUT", -1
    cap = 20000
    return {"backend": backend, "exit_code": code, "seconds": round(time.time() - started, 2),
            "stdout": out[-cap:], "stderr": err[-cap:]}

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
               "think": bool(CONFIG.get("think")),
               "options": {"temperature": CONFIG.get("temperature", 0.6), "num_ctx": CONFIG.get("num_ctx", 32768)}}
    if tools: payload["tools"] = tool_schemas()
    req = urllib.request.Request(CONFIG["ollama_url"].rstrip("/") + "/api/chat",
        data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    content, tool_calls = "", []
    with urllib.request.urlopen(req, timeout=900) as r:
        for line in r:
            if not line.strip(): continue
            chunk = json.loads(line)
            msg = chunk.get("message") or {}
            if msg.get("content"):
                content += msg["content"]
                emit("delta", {"text": msg["content"]})
            if msg.get("tool_calls"): tool_calls.extend(msg["tool_calls"])
            if chunk.get("done"): break
    return content, tool_calls

def run_agent(session, user_text, run_id=None):
    run_id = run_id or uuid.uuid4().hex[:12]
    with DB_LOCK, db() as c:
        c.execute("INSERT OR REPLACE INTO runs VALUES(?,?,?,?,?)", (run_id, session, "running", time.time(), None))
    add_message(session, "user", user_text)
    emit("run_started", {"run": run_id, "session": session})
    messages = [{"role": "system", "content": system_prompt()}] + history(session)
    final = ""
    try:
        for step in range(int(CONFIG.get("max_tool_steps", 24))):
            content, tool_calls = ollama_chat(messages)
            if content: final = content
            if not tool_calls:
                break
            messages.append({"role": "assistant", "content": content, "tool_calls": tool_calls})
            for call in tool_calls:
                fn = call.get("function") or {}
                name, args = fn.get("name", ""), fn.get("arguments") or {}
                if isinstance(args, str):
                    try: args = json.loads(args)
                    except Exception: args = {}
                emit("tool_call", {"run": run_id, "tool": name, "args": args})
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
                emit("tool_result", {"run": run_id, "tool": name,
                                     "result": json.dumps(result, ensure_ascii=False)[:4000]})
                add_message(session, "tool", json.dumps({"tool": name, "args": args, "result": result},
                                                        ensure_ascii=False)[:20000])
                messages.append({"role": "tool", "content": json.dumps(result, ensure_ascii=False)[:30000]})
        else:
            final = (final + "\n[tool step limit reached]").strip()
    except Exception as e:
        final = f"エラー: {type(e).__name__}: {e}\nOllama ({CONFIG['ollama_url']}, model={CONFIG['model']}) を確認してください。"
        emit("error", {"run": run_id, "error": str(e)})
    add_message(session, "assistant", final)
    with DB_LOCK, db() as c:
        c.execute("UPDATE runs SET state='done', finished=? WHERE id=?", (time.time(), run_id))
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
                        "LEFT JOIN sessions s ON s.id=r.session ORDER BY r.started DESC LIMIT 50")]
                    out = []
                    for r in runs:
                        end = r["finished"] or time.time()
                        msgs = [dict(m) for m in c.execute(
                            "SELECT role, content, created FROM messages WHERE session=? "
                            "AND created>=? AND created<=? ORDER BY created",
                            (r["session"], r["started"] - 1, end + 1))]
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
                                    "state": r["state"], "started": r["started"],
                                    "finished": r["finished"], "user": user[:300],
                                    "final": final[:300], "steps": steps})
                return self.send_json({"runs": out,
                                       "running": any(r["state"] == "running" for r in out)})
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
            if path == "/api/chat":
                sid = data.get("session") or ensure_session("メイン")
                run_id = uuid.uuid4().hex[:12]
                threading.Thread(target=run_agent, args=(sid, data["text"], run_id), daemon=True).start()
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
