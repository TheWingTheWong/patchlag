#!/bin/sh
# Boot a distro's official cloud image under KVM and run a script inside it over ssh.
# usage: boot.sh IMAGE_URL SCRIPT [FILE...]   (FILEs are copied to the guest's home first)
set -eu
url=$1; script=$2; shift 2
work=$(mktemp -d); cd "$work"
curl -fsSL --retry 4 -o disk.img "$url"
ssh-keygen -q -t ed25519 -N '' -f key
cat > user-data <<EOF
#cloud-config
users:
  - name: t
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: ["$(cat key.pub)"]
EOF
echo "instance-id: t" > meta-data
cloud-localds seed.img user-data meta-data
sudo qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2048 -display none -daemonize -pidfile qemu.pid \
  -drive file=disk.img,if=virtio,format=qcow2 -drive file=seed.img,if=virtio,format=raw \
  -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22
trap 'sudo kill $(sudo cat "$work/qemu.pid") 2>/dev/null || true' EXIT
o="-i key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"
i=0; until ssh $o -p 2222 t@127.0.0.1 true 2>/dev/null; do i=$((i+1)); [ $i -lt 60 ] || { echo "guest never came up"; exit 1; }; sleep 3; done
for f in "$@"; do scp -qr $o -P 2222 "$f" t@127.0.0.1:; done
ssh $o -p 2222 t@127.0.0.1 'bash -s' < "$script"
