#!/bin/bash
set -euo pipefail
workspace=$(cd "$(dirname "$0")/.." && pwd)
distribution=${1:-debian}
ownership=${2:-nftables-off}
case "$distribution/$ownership" in debian/nftables-on|debian/nftables-off|ubuntu/ufw-on) ;; *) echo 'Unsupported disposable VM case.' >&2; exit 1 ;; esac
cache_dir="$workspace/.cache/$distribution-vm"
run_dir=$(mktemp -d -t x-node-vm.XXXXXXXX)
qemu_pid=''
cleanup() {
    if [[ -n "$qemu_pid" ]]; then kill "$qemu_pid" 2>/dev/null || true; fi
    case "$run_dir" in /tmp/x-node-vm.*) rm -rf -- "$run_dir" ;; *) echo 'Unsafe VM cleanup path.' >&2 ;; esac
}
trap cleanup EXIT
mkdir -p "$cache_dir" "$workspace/dist"
if [[ "$distribution" == ubuntu ]]; then
    image_name=noble-server-cloudimg-amd64.img
    image_base=https://cloud-images.ubuntu.com/noble/current
    sums=SHA256SUMS
    checksum=sha256sum
else
    image_name=debian-13-genericcloud-amd64.qcow2
    image_base=https://cloud.debian.org/images/cloud/trixie/latest
    sums=SHA512SUMS
    checksum=sha512sum
fi
image="$cache_dir/$image_name"
if [[ ! -f "$image" ]]; then
    curl --fail --location --silent --show-error "$image_base/$image_name" -o "$image"
    curl --fail --location --silent --show-error "$image_base/$sums" -o "$cache_dir/$sums"
fi
(cd "$cache_dir" && awk -v file="$image_name" '$2 == file || $2 == "*" file' "$sums" | "$checksum" -c -)

accelerator=(-accel tcg -cpu max)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then accelerator=(-accel kvm -cpu host); fi
echo "Using QEMU accelerator: ${accelerator[*]}"

vm_packages="nftables, openssh-server, minisign, ca-certificates, iproute2, python3, ufw"
image_digest=$("$checksum" "$image" | awk '{print $1}')
prep_stamp="${image_digest}|${vm_packages}|v1"
prepared="$cache_dir/prepared-$image_name"
if [[ ! -f "$prepared" || "$(cat "$prepared.stamp" 2>/dev/null || true)" != "$prep_stamp" ]]; then
    echo "Preparing cached VM package image ($prepared)"
    qemu-img create -q -f qcow2 -F qcow2 -b "$image" "$run_dir/prep.qcow2" 8G
    cat >"$run_dir/prep-meta-data" <<'META'
instance-id: x-node-vm-prep
local-hostname: x-node-prep
META
    cat >"$run_dir/prep-user-data" <<PREP
#cloud-config
ssh_pwauth: false
package_update: true
packages: [$vm_packages]
runcmd:
  - cloud-init clean --logs --seed
  - truncate -s 0 /etc/machine-id
  - rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*
  - sync
  - systemctl --no-block poweroff
PREP
    cloud-localds "$run_dir/prep-seed.img" "$run_dir/prep-user-data" "$run_dir/prep-meta-data"
    qemu-system-x86_64 "${accelerator[@]}" -m 1536 -smp 2 -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 -drive "file=$run_dir/prep.qcow2,format=qcow2,if=virtio" -drive "file=$run_dir/prep-seed.img,format=raw,if=virtio" -netdev user,id=network -device virtio-net-pci,netdev=network -no-reboot -display none -serial "file:$run_dir/prep-console.log" &
    qemu_pid=$!
    prep_deadline=$((SECONDS + 600))
    while kill -0 "$qemu_pid" 2>/dev/null; do
        if (( SECONDS >= prep_deadline )); then
            cat "$run_dir/prep-console.log" || true
            exit 1
        fi
        sleep 2
    done
    wait "$qemu_pid"
    qemu_pid=''
    qemu-img convert -q -O qcow2 "$run_dir/prep.qcow2" "$prepared.tmp"
    mv -f "$prepared.tmp" "$prepared"
    printf '%s\n' "$prep_stamp" > "$prepared.stamp"
fi

cd "$workspace"
make build-amd64
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o dist/host-fixture ./cmd/host-fixture
ssh-keygen -q -t ed25519 -N '' -f "$run_dir/ssh-key"
public_key=$(cat "$run_dir/ssh-key.pub")
cat >"$run_dir/meta-data" <<'META'
instance-id: x-node-ci
local-hostname: x-node-fixture
META
cat >"$run_dir/user-data" <<USER
#cloud-config
ssh_pwauth: false
users:
  - name: fixture
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $public_key
write_files:
  - path: /etc/x-node-fixture-vm
    content: disposable
USER
cloud-localds "$run_dir/seed.img" "$run_dir/user-data" "$run_dir/meta-data"
qemu-img create -q -f qcow2 -F qcow2 -b "$prepared" "$run_dir/root.qcow2" 8G
qemu-system-x86_64 "${accelerator[@]}" -m 1536 -smp 2 -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 -drive "file=$run_dir/root.qcow2,format=qcow2,if=virtio" -drive "file=$run_dir/seed.img,format=raw,if=virtio" -netdev user,id=network,hostfwd=tcp:127.0.0.1:10022-:22 -device virtio-net-pci,netdev=network -display none -serial "file:$run_dir/console.log" &
qemu_pid=$!
ssh_args=(-i "$run_dir/ssh-key" -p 10022 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=2 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o BatchMode=yes)
ready=false
ready_deadline=$((SECONDS + 240))
while (( SECONDS < ready_deadline )); do
    if ssh "${ssh_args[@]}" fixture@127.0.0.1 'cloud-init status --wait >/dev/null'; then ready=true; break; fi
    sleep 1
done
if ! "$ready"; then cat "$run_dir/console.log"; exit 1; fi
scp -i "$run_dir/ssh-key" -P 10022 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null dist/x-node-linux-amd64 dist/xnodectl-linux-amd64 dist/host-fixture deploy/x-node.service deploy/x-node-firewall.service fixture@127.0.0.1:/tmp/
ssh "${ssh_args[@]}" fixture@127.0.0.1 'sudo install -m 0755 /tmp/x-node-linux-amd64 /usr/local/bin/x-node && sudo install -m 0755 /tmp/xnodectl-linux-amd64 /usr/local/bin/xnodectl && sudo install -m 0644 /tmp/x-node.service /etc/systemd/system/x-node.service && sudo install -m 0644 /tmp/x-node-firewall.service /etc/systemd/system/x-node-firewall.service && sudo mkdir -p /etc/x-node /var/lib/x-node && printf "{\"master_url\":\"wss://127.0.0.1:65534/v1/agents/connect\",\"token\":\"disposable-fixture-token\"}" | sudo tee /etc/x-node/bootstrap.json >/dev/null && sudo chmod 0600 /etc/x-node/bootstrap.json && sudo systemctl daemon-reload && sudo install -D -m 0755 /tmp/host-fixture /usr/local/libexec/x-node-host-fixture'
large_firewall_checks=0
if [[ "$distribution" == debian && "$ownership" == nftables-on ]]; then large_firewall_checks=1; fi
ssh "${ssh_args[@]}" fixture@127.0.0.1 "sudo env XNODE_LARGE_FIREWALL_CHECK=$large_firewall_checks /usr/local/libexec/x-node-host-fixture --ownership $ownership"

# A real reboot verifies restore ordering and that a fresh SSH connection works.
initial_boot=$(ssh "${ssh_args[@]}" fixture@127.0.0.1 'cat /proc/sys/kernel/random/boot_id')
echo 'Requesting disposable host reboot'
timeout 30s ssh "${ssh_args[@]}" fixture@127.0.0.1 'sudo systemctl enable x-node.service && sudo systemctl reboot --no-block' || true
rebooted=false
reboot_deadline=$((SECONDS + 240))
while (( SECONDS < reboot_deadline )); do
    # SSH starts before confirmed firewall restore/UFW takeover completes. An
    # early connection can be lost during that policy transition; wait until
    # the oneshot completed and the agent has a PID before verification itself.
    current_boot=$(timeout 8s ssh "${ssh_args[@]}" fixture@127.0.0.1 'sudo /usr/local/libexec/x-node-host-fixture --boot-ready' 2>/dev/null || true)
    if [[ -n "$current_boot" && "$current_boot" != "$initial_boot" ]]; then rebooted=true; break; fi
    sleep 1
done
if ! "$rebooted"; then
    echo 'Host did not return with a new boot identity, completed firewall restore and agent PID within four minutes.' >&2
    timeout 15s ssh "${ssh_args[@]}" fixture@127.0.0.1 'systemctl show x-node-firewall.service x-node.service --property=ActiveState,SubState,Result,MainPID,ExecMainStatus,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic; sudo journalctl -b -u x-node-firewall.service -u x-node.service --no-pager -n 60' || true
    cat "$run_dir/console.log"
    exit 1
fi
ssh "${ssh_args[@]}" fixture@127.0.0.1 'sudo /usr/local/libexec/x-node-host-fixture --after-reboot'
