#!/usr/bin/env python3
"""Mock-Ollama integration test: auth, tool loop, sandbox confinement, reminder."""
import json, os, pathlib, subprocess, sys, tempfile, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parent.parent
calls = {"n": 0}

class MockOllama(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        body = json.dumps({"models": [{"name": "qwen3.8:27b"}, {"name": "gemma4:26b"}]}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        calls["n"] += 1
        if calls["n"] == 1:  # first: request a shell tool
            msg = {"role": "assistant", "content": "", "tool_calls": [
                {"function": {"name": "shell", "arguments": {"command": "echo hello > made.txt && cat made.txt && ls /workspace"}}},
                {"function": {"name": "reminder_create", "arguments": {"title": "テスト通知", "when": "+2s"}}}]}
        else:
            assert any(m["role"] == "tool" for m in data["messages"]), "tool result must be fed back"
            msg = {"role": "assistant", "content": "ファイルを作ってリマインダーも入れたよ"}
        body = (json.dumps({"message": msg, "done": True}) + "\n").encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)

def req(url, payload=None, token=None):
    r = urllib.request.Request(url, data=json.dumps(payload).encode() if payload is not None else None,
        headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(r, timeout=30) as resp: return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

def main():
    mock = ThreadingHTTPServer(("127.0.0.1", 0), MockOllama)
    threading.Thread(target=mock.serve_forever, daemon=True).start()
    home = pathlib.Path(tempfile.mkdtemp(prefix="moba-test-"))
    (home / "config.json").write_text(json.dumps({
        "ollama_url": f"http://127.0.0.1:{mock.server_address[1]}", "model": "qwen3.8:27b",
        "approval_mode": "auto", "sandbox_backend": "bwrap" if subprocess.run(["which", "bwrap"], capture_output=True).returncode == 0 else "host"}))
    port = 18765
    proc = subprocess.Popen([sys.executable, str(ROOT / "server/moba_agent.py"),
                             "--home", str(home), "--host", "127.0.0.1", "--port", str(port)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(50):
            try:
                s, h = req(base + "/api/health")
                if s == 200: break
            except Exception: time.sleep(0.2)
        assert h["model"] == "qwen3.8:27b", h
        s, _ = req(base + "/api/sessions"); assert s == 401, "unauth must 401"
        token = (home / "token.txt").read_text().strip()
        s, d = req(base + "/api/models", token=token); assert "qwen3.8:27b" in d["models"], d
        s, d = req(base + "/api/chat", {"text": "ファイル作って"}, token); assert s == 200, d
        sid = d["session"]
        # wait for assistant final + reminder fire
        final = None
        for _ in range(100):
            s, d = req(base + f"/api/messages?session={sid}", token=token)
            texts = [m["content"] for m in d["messages"] if m["role"] == "assistant"]
            if any("リマインダーも入れた" in t for t in texts): final = texts; break
            time.sleep(0.3)
        assert final, d
        assert (home / "workspace/made.txt").read_text().strip() == "hello", "sandbox file"
        fired = False
        for _ in range(50):
            s, d = req(base + "/api/reminders", token=token)
            s2, sess = req(base + "/api/sessions", token=token)
            for ss in sess["sessions"]:
                s3, mm = req(base + f"/api/messages?session={ss['id']}", token=token)
                if any("テスト通知" in m["content"] for m in mm["messages"]): fired = True
            if fired: break
            time.sleep(0.3)
        assert fired, "reminder must fire"
        # sandbox confinement: path escape via file API tool path
        s, d = req(base + "/api/file?path=" + urllib.parse.quote("../token.txt"), token=token)
        assert s == 500 and "escapes" in d["error"], (s, d)
        # settings: model change persists
        s, d = req(base + "/api/settings", {"model": "gemma4:26b"}, token)
        assert d["settings"]["model"] == "gemma4:26b"
        assert json.loads((home / "config.json").read_text())["model"] == "gemma4:26b"
        print("ALL TESTS PASSED", {"home": str(home), "ollama_calls": calls["n"]})
    finally:
        proc.terminate()
        try: print(proc.communicate(timeout=5)[0][-2000:])
        except Exception: proc.kill()

if __name__ == "__main__":
    import urllib.parse, urllib.error
    main()
