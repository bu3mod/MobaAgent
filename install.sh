#!/bin/bash
# MobaAgent installer
#   curl -fsSL https://raw.githubusercontent.com/bu3mod/MobaAgent/main/install.sh | bash
# Options (env): MOBA_DIR=~/projects/MobaAgent OLLAMA_URL=http://127.0.0.1:11434 MODEL=qwen3.8:27b PORT=8765 NO_SERVICE=1
set -euo pipefail
REPO="${MOBA_REPO:-bu3mod/MobaAgent}"
BRANCH="${MOBA_BRANCH:-main}"
DIR="${MOBA_DIR:-$HOME/projects/MobaAgent}"
PORT="${PORT:-8765}"
OLLAMA_URL="${OLLAMA_URL:-http://127.0.0.1:11434}"
MODEL="${MODEL:-qwen3.8:27b}"

command -v python3 >/dev/null || { echo "ERROR: python3 が必要です"; exit 1; }
command -v curl >/dev/null || { echo "ERROR: curl が必要です"; exit 1; }
command -v bwrap >/dev/null || echo "NOTE: bubblewrap が無いのでサンドボックスは使えません (sudo apt install bubblewrap 推奨)"

echo "==> MobaAgent を $DIR へインストール"
mkdir -p "$(dirname "$DIR")"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
curl -fsSL "${MOBA_TARBALL_URL:-https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH}" -o "$TMP/src.tgz"
tar xzf "$TMP/src.tgz" -C "$TMP"
SRC="$(find "$TMP" -maxdepth 1 -type d -name 'MobaAgent-*' | head -1)"
[ -n "$SRC" ] || { echo "ERROR: ソース展開失敗"; exit 1; }

# upgrade-safe: keep existing agent_home (config/token/db/memory/workspace)
mkdir -p "$DIR/agent_home/workspace" "$DIR/agent_home/memory"
for d in server client cli vm deploy tests; do
  rm -rf "$DIR/$d"; cp -r "$SRC/$d" "$DIR/$d"
done
cp "$SRC/README.md" "$SRC/install.sh" "$DIR/" 2>/dev/null || true
chmod +x "$DIR/install.sh" "$DIR/cli/moba.py" "$DIR/server/moba_agent.py" 2>/dev/null || true

if [ ! -f "$DIR/agent_home/config.json" ]; then
  cat > "$DIR/agent_home/config.json" <<EOF
{
  "ollama_url": "$OLLAMA_URL",
  "model": "$MODEL",
  "temperature": 0.6,
  "num_ctx": 32768,
  "think": false,
  "approval_mode": "ask_dangerous",
  "sandbox_backend": "bwrap",
  "sandbox_network": true,
  "shell_timeout": 120,
  "max_tool_steps": 24,
  "webhook_url": "",
  "timezone": "Asia/Tokyo",
  "agent_name": "MobaAgent"
}
EOF
  echo "==> 設定を作成: Ollama=$OLLAMA_URL model=$MODEL"
else
  echo "==> 既存の設定・記憶・DBは保持しました"
fi

if [ "${NO_SERVICE:-0}" != "1" ] && command -v systemctl >/dev/null && systemctl --user is-system-running >/dev/null 2>&1; then
  mkdir -p "$HOME/.config/systemd/user"
  sed -e "s|%h/projects/MobaAgent|$DIR|g" -e "s|--port 8765|--port $PORT|" \
      "$DIR/deploy/moba-agent.service" > "$HOME/.config/systemd/user/moba-agent.service"
  systemctl --user daemon-reload
  systemctl --user enable moba-agent
  systemctl --user restart moba-agent
  sleep 3
  systemctl --user is-active moba-agent >/dev/null && echo "==> systemd user サービス起動済み (moba-agent)"
else
  echo "==> サービス登録はスキップ。手動起動:"
  echo "    python3 $DIR/server/moba_agent.py --home $DIR/agent_home --host 0.0.0.0 --port $PORT"
fi

# first start generates token; wait briefly then show where it is
for i in 1 2 3 4 5; do [ -f "$DIR/agent_home/token.txt" ] && break; sleep 1; done
IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo ""
echo "✅ MobaAgent インストール完了"
echo "   Webクライアント: http://${IP:-localhost}:$PORT"
echo "   トークン:        $DIR/agent_home/token.txt"
echo "   モデル変更:      設定画面から (Ollama: $OLLAMA_URL / $MODEL)"
echo "   Museエクスポート: 設定画面のインポートからZIPを選ぶ"
