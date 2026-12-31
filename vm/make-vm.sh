#!/bin/bash
# Create a real QEMU/KVM Ubuntu VM for MobaAgent execution. Requires /dev/kvm.
set -euo pipefail
[ -e /dev/kvm ] || { echo "ERROR: /dev/kvm not found. Enable VT-x in BIOS first."; exit 1; }
command -v qemu-system-x86_64 >/dev/null || { echo "ERROR: install qemu-system-x86"; exit 1; }
DIR="${1:-$HOME/projects/MobaAgent/vm-data}"; mkdir -p "$DIR"; cd "$DIR"
IMG=ubuntu-24.04-server-cloudimg-amd64.img
[ -f "$IMG" ] || curl -LO "https://cloud-images.ubuntu.com/releases/24.04/release/$IMG"
[ -f disk.qcow2 ] || qemu-img create -f qcow2 -b "$IMG" -F qcow2 disk.qcow2 40G
cat > user-data <<'EOF'
#cloud-config
users:
  - name: agent
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: []
package_update: true
packages: [python3, git, curl, build-essential]
EOF
echo "Edit user-data to add your SSH public key, then:"
echo "cloud-localds seed.iso user-data  # from cloud-image-utils"
echo "qemu-system-x86_64 -enable-kvm -m 8192 -smp 4 -drive file=disk.qcow2,format=qcow2 -drive file=seed.iso,format=raw,if=virtio -netdev user,id=n0,hostfwd=tcp::2222-:22,hostfwd=tcp::8765-:8765 -device virtio-net-pci,netdev=n0 -nographic"
