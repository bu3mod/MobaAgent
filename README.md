# MobaAgent — 自前PCで動く個人エージェント

## インストール（curl）
```bash
curl -fsSL https://raw.githubusercontent.com/bu3mod/MobaAgent/main/install.sh | bash
# Ollamaが別マシンの場合:
curl -fsSL https://raw.githubusercontent.com/bu3mod/MobaAgent/main/install.sh | OLLAMA_URL=http://<ollama-host>:11434 MODEL=qwen3.8:27b bash
```

Ollama のモデル（既定 **qwen3.8:27b**、設定画面で変更可能）を頭脳に、自分の PC の中で
実行・記憶・リマインダー・定期実行ができる Muse 相当の自前サービス。
サーバーは Python 標準ライブラリのみ（pip 不要）。クライアントは PWA Web アプリ＋CLI。

## 構成
- `server/moba_agent.py` — サーバー本体（REST + SSE、SQLite）
- `client/` — PWA クライアント（チャット/リマインダー/タスク/ファイル/設定、承認カード、通知）
- `cli/moba.py` — CLI クライアント
- `agent_home/` — 状態（config.json / token.txt / moba.db / memory/ / workspace/）
- `vm/` — 実行環境の説明と本物 VM 作成スクリプト
- `tests/test_moba.py` — モック Ollama 統合テスト

## できること
- チャット（ストリーミング、セッション、履歴永続化）
- ツール実行: shell（bubblewrap サンドボックス / Docker / ホスト切替）、ファイル読み書き・検索、
  Web 検索・URL 取得（APIキー不要）、汎用 HTTP（自分の Webhook/リレー先のみ）
- 長期記憶: `agent_home/memory/MEMORY.md` 等を毎回読み込み、memory ツールで更新。
  スキルは `memory/skills/<name>/SKILL.md` を置くと一覧提示される
- リマインダー（単発/毎日/毎週/間隔）と定期エージェント実行（kind=agent）
- 承認モード: 自動 / 危険な操作だけ確認 / 変更系全部確認
- 通知: クライアント通知（Notification API）＋任意の Webhook URL
  ※ LINE 等の外部サービス API は取得しない方針。自分のリレーを Webhook に挿す口だけある
- モデル変更: 設定画面で Ollama のモデル一覧から選択（URL も変更可）

## 起動
```bash
python3 server/moba_agent.py --home agent_home --host 0.0.0.0 --port 8765
# ブラウザで http://<PCのIP>:8765 、トークンは agent_home/token.txt
```
systemd user 常駐: `deploy/moba-agent.service` を `~/.config/systemd/user/` へ。

CLI:
```bash
MOBA_URL=http://127.0.0.1:8765 MOBA_TOKEN=<token> python3 cli/moba.py "今日の予定を整理して"
```

## Museエクスポートのインポート
設定画面の「Museエクスポートのインポート」から、「Download your agent data」のZIPを選ぶだけ。
CLI でも可: `python3 cli/moba.py import <export.zip>`
形式は自動判別する（公式レイアウト未公開のため）:
- `MEMORY.md` 等・`memory/` 配下 → 長期記憶へ
- `custom-skills/` → スキルへ
- チャット履歴（JSON/JSONL/Markdown の user/assistant ターン）→ セッションとして取り込み（重複はスキップ）
- その他のワークスペースファイル → `workspace/imported/` へ
- 秘密鍵・認証情報ファイルは取り込まない。結果レポートは画面と `agent_home/last-import-report.json` に出る

## 機能（Muse相当を目指した範囲）
- チャット／サイドチャット（削除・名前変更・全文検索）、添付ファイル・画像（visionモデルへ画像送信）
- フィード（ブリーフに基づく記事生成）、アイデア（提案・実行・興味なし）
- 目標（進捗記録）、リマインダー・定期実行・監視（ポーリング）
- ライブラリ（アップロード／ダウンロード）、スペース（workspace/spaces のHTMLアプリを配信）
- メモリ閲覧・編集・削除、エージェント名／アバター変更
- 音声入力（対応ブラウザのみ表示）・読み上げ、通知・Webhook
- サブエージェント委任、深掘り調査（検索＋出典取得）ツール
- Museエクスポートのインポート、自分のデータのエクスポート

実装していないもの（できないもの）: Muse Network（他ユーザーとの連携）、LINE/Gmail等の公式コネクタ（API取得なしの方針）、画像・動画生成モデル、電話、決済、ペアリングデバイス。

## 正直な限界
- 既定サンドボックスは bubblewrap であって VM ではない（yuta は KVM 無効。`vm/README.md` 参照）
- 頭脳はローカル 27B モデル。Muse 本体とは推論力・ツール判断に差がある
- 音声・画像生成・外部サービス連携（Gmail/LINE 等の公式 API）は未実装
- LAN/Tailscale 内利用前提。インターネット公開するならリバースプロキシ＋HTTPS を前段に置くこと
