#!/usr/bin/env python3
"""MobaAgent CLI client. Env: MOBA_URL (default http://127.0.0.1:8765), MOBA_TOKEN."""
import json, os, sys, urllib.request

BASE = os.environ.get("MOBA_URL", "http://127.0.0.1:8765").rstrip("/")
TOKEN = os.environ.get("MOBA_TOKEN", "")

def api(path, payload=None):
    req = urllib.request.Request(BASE + path,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read() or b"{}")

def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print("usage: moba.py <message...> | reminders | tasks | models | health"); return
    cmd = sys.argv[1]
    if cmd == "health": print(api("/api/health")); return
    if cmd == "reminders": print(json.dumps(api("/api/reminders"), ensure_ascii=False, indent=2)); return
    if cmd == "tasks": print(json.dumps(api("/api/tasks"), ensure_ascii=False, indent=2)); return
    if cmd == "models": print(json.dumps(api("/api/models"), ensure_ascii=False, indent=2)); return
    if cmd == "import":
        data = open(sys.argv[2], "rb").read()
        req = urllib.request.Request(BASE + "/api/import", data=data, method="POST",
            headers={"Content-Type": "application/zip", "Authorization": f"Bearer {TOKEN}"})
        with urllib.request.urlopen(req, timeout=1800) as r:
            print(r.read().decode()); return
    # chat: stream events until run_done
    import threading
    done = threading.Event()
    def listen():
        req = urllib.request.Request(BASE + "/api/events", headers={"Authorization": f"Bearer {TOKEN}"})
        event = None
        with urllib.request.urlopen(req, timeout=900) as r:
            for raw in r:
                line = raw.decode(errors="replace").strip()
                if line.startswith("event:"): event = line[6:].strip()
                elif line.startswith("data:"):
                    d = json.loads(line[5:])
                    if event == "delta": print(d["text"], end="", flush=True)
                    elif event == "tool_call": print(f"\n[tool] {d['tool']} {json.dumps(d['args'], ensure_ascii=False)[:200]}", flush=True)
                    elif event == "approval": print(f"\n[承認待ち] id={d['id']} {d['tool']} — Webクライアントで承認", flush=True)
                    elif event == "run_done": print(); done.set(); return
    t = threading.Thread(target=listen, daemon=True); t.start()
    import time; time.sleep(0.5)
    api("/api/chat", {"text": " ".join(sys.argv[1:])})
    done.wait(timeout=900)

if __name__ == "__main__":
    main()
