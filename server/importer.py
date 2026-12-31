#!/usr/bin/env python3
"""Import a Muse 'Download your agent data' export (or MobaAgent migration pack) ZIP.

Format-tolerant: the official export layout is not documented, so files are
classified by name/content:
  MEMORY.md/USER.md/SOUL.md/...      -> agent_home/memory/
  **/memory/**                       -> agent_home/memory/**
  **/custom-skills/**                -> agent_home/memory/skills/**
  chat transcripts (.json/.jsonl/.md with user/assistant turns) -> sessions+messages in SQLite
  everything else (workspace files)  -> agent_home/workspace/imported/<path>
Secrets are never imported: private keys, credential/token files, .ssh/.gnupg.
"""
import hashlib, json, pathlib, re, shutil, sqlite3, time, uuid, zipfile

CORE_MD = {"MEMORY.md", "USER.md", "SOUL.md", "IDENTITY.md", "AGENTS.md", "TOOLS.md", "HEARTBEAT.md"}
SECRET_NAMES = re.compile(r"(^|/)(\.ssh|\.gnupg|credentials?|secrets?|token\.txt|.*\.pem|.*\.key|id_rsa.*|id_ed25519$|.*\.env(\..*)?)$", re.I)
MAX_FILE = 300 * 1024 * 1024
MAX_TOTAL = 4 * 1024 * 1024 * 1024

def _safe_rel(name):
    p = pathlib.PurePosixPath(name.replace("\\", "/"))
    parts = [x for x in p.parts if x not in ("", ".", "..", "/")]
    return pathlib.Path(*parts) if parts else None

def _text_of(content):
    if isinstance(content, str): return content
    if isinstance(content, list):
        out = []
        for item in content:
            if isinstance(item, str): out.append(item)
            elif isinstance(item, dict):
                out.append(str(item.get("text") or item.get("content") or ""))
        return "\n".join(x for x in out if x)
    if isinstance(content, dict):
        return str(content.get("text") or content.get("content") or "")
    return ""

def _conversations_from_json(data, fallback_title):
    """Yield (title, [(role, text), ...]) from many plausible transcript shapes."""
    found = []
    def messages_of(obj):
        msgs = []
        if isinstance(obj, list):
            for item in obj:
                if isinstance(item, dict):
                    role = str(item.get("role") or item.get("speaker") or item.get("author") or "").lower()
                    if role in ("user", "human"): role = "user"
                    elif role in ("assistant", "ai", "model", "muse"): role = "assistant"
                    else: continue
                    text = _text_of(item.get("content") if "content" in item else item.get("text") or item.get("body") or "")
                    if text.strip(): msgs.append((role, text))
        return msgs
    def walk(obj, title):
        if isinstance(obj, dict):
            t = obj.get("title") or obj.get("name") or obj.get("thread_title") or title
            for key in ("messages", "turns", "history", "transcript", "items"):
                if isinstance(obj.get(key), list):
                    msgs = messages_of(obj[key])
                    if msgs: found.append((str(t or fallback_title), msgs)); return
            for v in obj.values(): walk(v, t)
        elif isinstance(obj, list):
            msgs = messages_of(obj)
            if msgs: found.append((str(title or fallback_title), msgs))
            else:
                for v in obj: walk(v, title)
    walk(data, fallback_title)
    return found

def _conversations_from_md(text, fallback_title):
    title_m = re.search(r"^#\s+(.+)$", text, re.M)
    title = title_m.group(1).strip() if title_m else fallback_title
    msgs = []
    # pattern A: ## <time> — user/assistant ... / ### user — <time>
    parts = re.split(r"^#{2,3}\s+(?:.*?[—\-–]\s*)?(user|assistant)\b.*$", text, flags=re.M | re.I)
    if len(parts) > 2:
        for i in range(1, len(parts) - 1, 2):
            body = parts[i + 1].strip()
            body = re.split(r"^(?:---\s*$|##\s+(?:Turn|Exchange)\b.*$)", body, flags=re.M)[0].strip()
            body = re.sub(r"^- Sequence:.*\n", "", body, flags=re.M).strip()
            if body: msgs.append((parts[i].lower(), body))
        if msgs: return [(title, msgs)]
    # pattern B: Speaker: user ... followed by > blockquote (line-based)
    speaker, buf = None, []
    def flush():
        if speaker in ("user", "assistant") and buf:
            body = "\n".join(buf).strip()
            if body: msgs.append((speaker, body))
    for ln in text.splitlines():
        m = re.match(r"^- Speaker:\s*(\w+)\s*$", ln)
        if m:
            flush(); speaker, buf = m.group(1).lower(), []
        elif speaker is not None:
            if re.match(r"^- (Sequence|Time|Turn ID):", ln): continue
            if ln.startswith("## "):
                flush(); speaker, buf = None, []; continue
            if ln.strip() == "---" and buf: continue
            buf.append(re.sub(r"^>\s?", "", ln))
    flush()
    if msgs: return [(title, msgs)]
    # pattern C: ## User / ## Assistant headings
    parts = re.split(r"^#{1,3}\s*(user|assistant|human|ai)\s*:?\s*$", text, flags=re.M | re.I)
    if len(parts) > 2:
        for i in range(1, len(parts) - 1, 2):
            role = "user" if parts[i].lower() in ("user", "human") else "assistant"
            if parts[i + 1].strip(): msgs.append((role, parts[i + 1].strip()))
    return [(title, msgs)] if msgs else []

def import_zip(zip_path, home):
    home = pathlib.Path(home)
    memory_dir, ws_dir = home / "memory", home / "workspace" / "imported"
    memory_dir.mkdir(parents=True, exist_ok=True); ws_dir.mkdir(parents=True, exist_ok=True)
    report = {"memory_files": 0, "skill_files": 0, "workspace_files": 0, "workspace_bytes": 0,
              "sessions_imported": 0, "messages_imported": 0, "sessions_skipped_duplicate": 0,
              "skipped_secrets": [], "skipped_large": [], "unparsed": []}
    conversations = []
    total = 0
    with zipfile.ZipFile(zip_path) as z:
        for info in z.infolist():
            if info.is_dir(): continue
            rel = _safe_rel(info.filename)
            if rel is None: continue
            rel_s = str(rel)
            if SECRET_NAMES.search(rel_s) or "PRIVATE KEY" in rel_s:
                report["skipped_secrets"].append(rel_s); continue
            if info.file_size > MAX_FILE or total + info.file_size > MAX_TOTAL:
                report["skipped_large"].append(rel_s); continue
            total += info.file_size
            parts = rel.parts
            name = rel.name
            # --- memory / skills routing
            dest = None; kind = None
            if name in CORE_MD and "memory" not in parts:
                dest, kind = memory_dir / name, "memory_files"
            elif "custom-skills" in parts:
                dest = memory_dir / "skills" / pathlib.Path(*parts[parts.index("custom-skills") + 1:])
                kind = "skill_files"
            elif "memory" in parts and name.endswith((".md", ".txt", ".json", ".yaml", ".yml")):
                dest = memory_dir / pathlib.Path(*parts[parts.index("memory") + 1:])
                kind = "memory_files"
            if dest is not None:
                dest.parent.mkdir(parents=True, exist_ok=True)
                with z.open(info) as src, open(dest, "wb") as out: shutil.copyfileobj(src, out)
                report[kind] += 1
                continue
            # --- chat transcript candidates
            lower = rel_s.lower()
            is_chat_path = any(k in lower for k in ("chat", "transcript", "conversation", "02-chats"))
            if name.endswith((".json", ".jsonl")) and info.file_size < 200 * 1024 * 1024:
                raw = z.read(info).decode(errors="replace")
                convs = []
                try:
                    if name.endswith(".jsonl"):
                        objs = [json.loads(ln) for ln in raw.splitlines() if ln.strip()]
                        convs = _conversations_from_json(objs, rel.stem)
                    else:
                        convs = _conversations_from_json(json.loads(raw), rel.stem)
                except Exception:
                    convs = []
                if convs:
                    conversations.extend(convs); continue
                if is_chat_path: report["unparsed"].append(rel_s)
            if name.endswith(".md") and is_chat_path:
                convs = _conversations_from_md(z.read(info).decode(errors="replace"), rel.stem)
                if convs:
                    conversations.extend(convs); continue
                report["unparsed"].append(rel_s); continue
            # --- everything else: workspace file
            dest = ws_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, open(dest, "wb") as out: shutil.copyfileobj(src, out)
            report["workspace_files"] += 1; report["workspace_bytes"] += info.file_size
    # --- insert conversations (dedupe by title + first-message hash)
    conn = sqlite3.connect(home / "moba.db"); conn.row_factory = sqlite3.Row
    existing = set()
    for r in conn.execute("SELECT s.title AS t, (SELECT content FROM messages m WHERE m.session=s.id ORDER BY created LIMIT 1) AS first FROM sessions s"):
        if r["first"]: existing.add((r["t"], hashlib.sha256(r["first"].encode()).hexdigest()))
    now = time.time()
    for title, msgs in conversations:
        if not msgs: continue
        key = (title, hashlib.sha256(msgs[0][1].encode()).hexdigest())
        if key in existing:
            report["sessions_skipped_duplicate"] += 1; continue
        existing.add(key)
        sid = uuid.uuid4().hex[:12]
        conn.execute("INSERT INTO sessions VALUES(?,?,?,?)", (sid, title[:120], now, now))
        for i, (role, text) in enumerate(msgs):
            conn.execute("INSERT INTO messages VALUES(?,?,?,?,?,?)",
                         (uuid.uuid4().hex, sid, role, text, '{"imported":true}', now + i * 0.001))
        report["sessions_imported"] += 1; report["messages_imported"] += len(msgs)
    conn.commit(); conn.close()
    report["imported_at"] = now
    (home / "last-import-report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2))
    return report

if __name__ == "__main__":
    import sys
    print(json.dumps(import_zip(sys.argv[1], sys.argv[2]), ensure_ascii=False, indent=2))
