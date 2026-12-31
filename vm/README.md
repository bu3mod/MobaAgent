# 実行環境について（正直なラベル）

現在の yuta は `/dev/kvm` が無く（VT-x が BIOS で無効の疑い）、qemu-system-x86_64 も未導入。
そのため既定の実行バックエンドは **bubblewrap サンドボックス**（user/mount/pid/network 名前空間隔離）。
これは VM ではない。ワークスペース以外は読み取り専用で、ホストのホームには触れない。

## 本物の VM に切り替える条件
1. BIOS で Intel VT-x を有効化 → `/dev/kvm` が出る
2. `sudo apt install qemu-system-x86 cloud-image-utils`（要パスワード）
3. `vm/make-vm.sh` で Ubuntu cloud image の VM を作成（SSH 鍵注入、cloud-init）
4. 設定の実行バックエンドを docker / host 相当にし、VM 内でエージェントを動かすか、
   shell ツールを VM への SSH 経由に差し替える

Docker バックエンドも実装済み（設定で切替）。yuta では muse ユーザーが docker グループ外のため
現状は使えない。`sudo usermod -aG docker muse` で有効化できる（docker グループは実質 root 相当なので注意）。
