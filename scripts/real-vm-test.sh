#!/usr/bin/env bash
# Real-VM check: builds msksd/msks, downloads a pinned cloud-hypervisor, kernel
# and Alpine rootfs (sha256-verified), then boots and stops a real microVM
# through the msksd API with KVM.
#
# Run on a host with /dev/kvm and Docker:
#
#     scripts/real-vm-test.sh
#
# The host is not modified beyond a cache directory (default
# <repo>/.cache/real-vm, override with REAL_VM_CACHE). The container needs
# /dev/kvm, /dev/net/tun and NET_ADMIN. All network work (taps, nftables,
# DHCP, DNS) happens inside the container's own network namespace, so the
# host's interfaces, routes and firewall are never touched.
# Checks: boot, power-button stop, restart/reset/delete, the cidata seed disk
# mounted and printed by the guest, and guest networking (DHCP lease, DNS,
# egress, host.msks, host port blocked, outside DNS blocked).
# Shares and later phases are not exercised yet (not implemented).
#
# Original msks (https://github.com/mcdonc/msks, MIT, Chris McDonough) is the
# behavioural reference; nothing here is copied from it.
set -euo pipefail

# ---- pinned inputs --------------------------------------------------------
CH_VERSION=v54.0
CH_URL=https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/$CH_VERSION/cloud-hypervisor-static
CH_SHA256=4f4f98a3d661a40f3e5272627cc895a1b2e525f2f6bedf5f895f9cd21ba5c65b

KERNEL_TAG=ch-release-v6.16.9-20261001
KERNEL_URL=https://github.com/cloud-hypervisor/linux/releases/download/$KERNEL_TAG/vmlinux-x86_64
KERNEL_SHA256=0d1d7ec2443f9a65fa1191ffb5ca2370934964405cece218b20796f0a4520b23

ALPINE_URL=https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/x86_64/alpine-minirootfs-3.22.8-x86_64.tar.gz
ALPINE_SHA256=2d7f46af9b7e86ad64ebeba3fe9b75b62dd5b259e708afb2ab21268f627696e5

RUST_IMAGE=${RUST_IMAGE:-rust:1-bookworm}

# ---- host side: start the container ---------------------------------------
if [ "${1:-}" != "--inner" ]; then
  repo=$(cd "$(dirname "$0")/.." && pwd)
  cache=${REAL_VM_CACHE:-$repo/.cache/real-vm}
  [ -c /dev/kvm ] || { echo "FAIL: /dev/kvm not found on this host" >&2; exit 2; }
  command -v docker >/dev/null || { echo "FAIL: docker not found" >&2; exit 2; }
  mkdir -p "$cache"
  [ -c /dev/net/tun ] || { echo "FAIL: /dev/net/tun not found on this host" >&2; exit 2; }
  exec docker run --rm --memory 4g -e CARGO_BUILD_JOBS=2 --device /dev/kvm --device /dev/net/tun \
    --cap-add NET_ADMIN --cap-add NET_RAW --sysctl net.ipv4.ip_forward=1 \
    -v "$repo":/src:ro -v "$cache":/cache \
    -e RUSTUP_TOOLCHAIN=stable \
    "$RUST_IMAGE" bash /src/scripts/real-vm-test.sh --inner
fi

# ---- container side --------------------------------------------------------
export DEBIAN_FRONTEND=noninteractive
export CARGO_HOME=/cache/cargo CARGO_TARGET_DIR=/cache/target
step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; dump; exit 1; }
WORK=$(mktemp -d)
STATE=$WORK/state
SOCK=$WORK/msksd.sock
DAEMON_PID=
dump() {
  echo "---- msksd log" >&2; tail -n 40 "$WORK/msksd.log" >&2 || true
  echo "---- guest console" >&2; tail -n 60 "$WORK/console.log" >&2 || true
  for f in "$STATE"/vms/*/vmm.log; do [ -f "$f" ] && { echo "---- $f" >&2; tail -n 30 "$f" >&2; }; done
}
cleanup() { [ -n "$DAEMON_PID" ] && kill "$DAEMON_PID" 2>/dev/null || true; pkill -f cloud-hypervisor 2>/dev/null || true; pkill -f 'tail -f .*/console-in-' 2>/dev/null || true; }
trap cleanup EXIT

fetch() { # url sha256 dest
  if [ -f "$3" ] && echo "$2  $3" | sha256sum -c --status; then return; fi
  curl -fsSL --retry 3 -o "$3.part" "$1"
  echo "$2  $3.part" | sha256sum -c --status || { echo "FAIL: checksum mismatch for $1" >&2; exit 1; }
  mv "$3.part" "$3"
}

step "tools"
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends socat qemu-utils e2fsprogs genisoimage iproute2 nftables curl ca-certificates >/dev/null

step "downloads (pinned, sha256-verified)"
mkdir -p /cache/dl
fetch "$CH_URL" "$CH_SHA256" /cache/dl/cloud-hypervisor
fetch "$KERNEL_URL" "$KERNEL_SHA256" /cache/dl/vmlinux
fetch "$ALPINE_URL" "$ALPINE_SHA256" /cache/dl/alpine-minirootfs.tar.gz
install -m 0755 /cache/dl/cloud-hypervisor /usr/local/bin/cloud-hypervisor
cloud-hypervisor --version

step "build msksd and msks"
cp -r /src/Cargo.toml /src/Cargo.lock /src/crates /src/rust-toolchain.toml "$WORK"/ 2>/dev/null
( cd "$WORK" && cargo build -q -p msksd -p msks )
BIN=/cache/target/debug

step "guest image (Alpine minirootfs + busybox acpid, ext4)"
ROOT=$WORK/rootfs
mkdir -p "$ROOT" && tar -xzf /cache/dl/alpine-minirootfs.tar.gz -C "$ROOT"
cat > "$ROOT/etc/inittab" <<'EOF'
::sysinit:/bin/mount -t proc proc /proc
::sysinit:/bin/mount -t sysfs sys /sys
::sysinit:/bin/mount -t devtmpfs dev /dev
::sysinit:/bin/echo MSKS-GUEST-UP
::once:/bin/sh /selftest.sh
::respawn:/sbin/acpid -f
::ctrlaltdel:/sbin/poweroff
EOF
mkdir -p "$ROOT/etc/acpi"
printf '#!/bin/sh\n/sbin/poweroff\n' > "$ROOT/etc/acpi/power.sh"; chmod 755 "$ROOT/etc/acpi/power.sh"
echo 'button/power power.sh' > "$ROOT/etc/acpid.conf"
# Guest self-test: prints marker lines on the serial console.
HOSTIP=$(hostname -i | awk '{print $1}')
mkdir -p "$ROOT/usr/share/udhcpc" "$ROOT/mnt"
cat > "$ROOT/usr/share/udhcpc/msks.script" <<'EOF'
#!/bin/sh
case "$1" in bound|renew)
  ip addr flush dev "$interface"
  ip addr add "$ip/$mask" dev "$interface"
  ip route add default via "$router" dev "$interface"
  echo "nameserver $dns" > /etc/resolv.conf
  echo "NET-LEASE ip=$ip mask=$mask router=$router dns=$dns" ;;
esac
EOF
chmod 755 "$ROOT/usr/share/udhcpc/msks.script"
cat > "$ROOT/selftest.sh" <<EOF
#!/bin/sh
for d in /dev/vd?; do
  # The test kernel has no iso9660: read the seed disk raw (ISO9660 keeps file
  # contents unencoded, so strings finds the volume label and the script).
  dd if=\$d bs=64k count=16 2>/dev/null | strings > /tmp/seed.txt
  if grep -qi 'cidata' /tmp/seed.txt; then
    echo "SEED-MOUNT \$d"
    grep -qi 'user-data' /tmp/seed.txt && echo "SEED-FILE user-data"
    grep -E '^#!/bin/sh|^key=' /tmp/seed.txt | sed 's/^/SEED-USER-DATA | /'
    break
  fi
done
ip link set eth0 up 2>&1 | sed 's/^/NET-LINK /'
udhcpc -i eth0 -n -q -s /usr/share/udhcpc/msks.script || echo NET-LEASE-FAILED
GW=\$(ip route | awk '/default/ {print \$3}')
nslookup host.msks | grep -q "Address.*\$GW" && echo "NET-HOSTMSKS-OK \$GW" || echo NET-HOSTMSKS-FAILED
nslookup example.com >/dev/null 2>&1 && echo NET-DNS-OK || echo NET-DNS-FAILED
wget -T 10 -q -O /dev/null http://example.com && echo NET-EGRESS-OK || echo NET-EGRESS-FAILED
wget -T 5 -q -O /dev/null http://$HOSTIP:8099/ && echo NET-HOSTPORT-REACHABLE || echo NET-HOSTPORT-BLOCKED
nslookup example.com 1.1.1.1 >/dev/null 2>&1 && echo NET-OUTSIDE-DNS-REACHABLE || echo NET-OUTSIDE-DNS-BLOCKED
nslookup iana.org >/dev/null 2>&1 && echo NET-OTHER-RESOLVES || echo NET-OTHER-NXDOMAIN
wget -T 5 -q -O /dev/null http://1.1.1.1/ && echo NET-RAWIP-REACHABLE || echo NET-RAWIP-BLOCKED
echo NET-DONE
# The host writes the other VM's address on the console once both have leases.
read -t 300 -r L </dev/console
PEER=\${L#PEER=}
echo "PEER-ADDR \$PEER"
ping -c 2 -W 3 \$PEER >/dev/null 2>&1 && echo PEER-REACHABLE || echo PEER-BLOCKED
echo PEER-DONE
EOF
chmod 755 "$ROOT/selftest.sh"
# A listener on the container's own address: the guest must not reach it.
socat TCP-LISTEN:8099,fork,reuseaddr SYSTEM:'echo HTTP/1.0 200 OK; echo; echo hostport' >/dev/null 2>&1 &
truncate -s 256M "$WORK/rootfs.img"
mkfs.ext4 -q -F -d "$ROOT" "$WORK/rootfs.img"

step "start msksd (unix socket only)"
MSKSD_STATE_DIR=$STATE MSKSD_SOCKET=$SOCK MSKSD_HOST= \
MSKSD_CLOUD_HYPERVISOR=/usr/local/bin/cloud-hypervisor \
MSKSD_SHUTDOWN_TIMEOUT_S=60 MSKSD_EGRESS_ENABLED=true MSKSD_EGRESS_UPLINK=eth0 \
  "$BIN/msksd" serve >"$WORK/msksd.log" 2>&1 &
DAEMON_PID=$!
for _ in $(seq 1 100); do [ -S "$SOCK" ] && break; sleep 0.1; done
[ -S "$SOCK" ] || fail "msksd did not open its socket"
export MSKSC_URL=unix://$SOCK
msks() { "$BIN/msks" "$@"; }
msks health | grep -q '"status": "ok"' || fail "health"

step "create and start a real VM"
SSHKEY='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMsksRealVmTestKeyNotARealKey0000000000 msks-test'
create_vm() {  # name -> sets VMID
  out=$(msks create "$1" --ssh-key "$SSHKEY" --kernel /cache/dl/vmlinux --rootfs "$WORK/rootfs.img" --cpus 1 --mem-mib 256)
  echo "$out" | grep -q '"status": "created"' || fail "create $1"
  VMID=$(echo "$out" | grep -o '"id": "[0-9a-f]*"' | head -n1 | grep -o '[0-9a-f]\{10\}')
  [ -n "$VMID" ] || fail "no id in create output"
}
# The serial console socket only carries output while someone is connected:
# attach as soon as it appears. Input comes from the file console-in-<name>.
attach_console() {  # name id log
  : >"$WORK/console-in-$1"
  ( for _ in $(seq 1 300); do
      s="$STATE/vms/$2/console.sock"; [ -S "$s" ] && break; sleep 0.1; done
    tail -f "$WORK/console-in-$1" | exec socat - "UNIX-CONNECT:$s" ) >"$3" 2>&1 &
}
create_vm real1; ID1=$VMID
attach_console real1 "$ID1" "$WORK/console.log"
msks start real1 | grep -q running || fail "start did not report running"
for _ in $(seq 1 60); do grep -q MSKS-GUEST-UP "$WORK/console.log" && break; sleep 1; done
grep -q 'Linux version' "$WORK/console.log" && echo "ok: kernel booted ($(grep -m1 'Linux version' "$WORK/console.log" | cut -c1-70))"
grep -q MSKS-GUEST-UP "$WORK/console.log" || fail "guest userspace did not come up within 60 s"
echo "ok: guest userspace is up (MSKS-GUEST-UP on the serial console)"
msks ls | grep -q running || fail "ls does not show running"

step "guest self-test (cidata seed and networking, read from the serial console)"
for _ in $(seq 1 90); do grep -q NET-DONE "$WORK/console.log" && break; sleep 1; done
echo "---- guest report"; grep -E '^(SEED|NET)-' "$WORK/console.log" || true; echo "----"
grep -q '^SEED-MOUNT' "$WORK/console.log" || fail "guest could not mount the cidata disk (kernel without iso9660?)"
grep -q 'SEED-FILE user-data' "$WORK/console.log" || fail "seed has no user-data"
grep -q '^SEED-USER-DATA | #!/bin/sh' "$WORK/console.log" || fail "seed user-data is not the msks seed script"
grep -q 'SEED-USER-DATA | key=.ssh-ed25519 .*msks-client:real1' "$WORK/console.log" || fail "the ssh key is not in the seed"
echo "ok: guest mounted the cidata disk and printed its user-data"
grep -q '^NET-LEASE ' "$WORK/console.log" || fail "no DHCP lease"
grep -q '^NET-HOSTMSKS-OK' "$WORK/console.log" || fail "host.msks did not resolve to the gateway"
grep -q '^NET-DNS-OK' "$WORK/console.log" || fail "DNS through the tap resolver failed"
grep -q '^NET-EGRESS-OK' "$WORK/console.log" || fail "guest has no egress"
grep -q '^NET-HOSTPORT-BLOCKED' "$WORK/console.log" || fail "guest reached a port on the host"
grep -q '^NET-OUTSIDE-DNS-BLOCKED' "$WORK/console.log" || fail "guest reached an outside resolver"
echo "ok: DHCP lease, host.msks, DNS, egress; host port and outside DNS blocked"

step "two VMs: neither reaches the other"
create_vm real2; ID2=$VMID
attach_console real2 "$ID2" "$WORK/console2.log"
msks start real2 | grep -q running || fail "start real2"
for _ in $(seq 1 120); do grep -q '^NET-LEASE ' "$WORK/console2.log" && break; sleep 1; done
IP1=$(grep -m1 '^NET-LEASE ' "$WORK/console.log" | sed 's/.*ip=\([0-9.]*\).*/\1/')
IP2=$(grep -m1 '^NET-LEASE ' "$WORK/console2.log" | sed 's/.*ip=\([0-9.]*\).*/\1/')
echo "real1=$IP1 real2=$IP2"
[ -n "$IP1" ] && [ -n "$IP2" ] && [ "$IP1" != "$IP2" ] || fail "the two guests did not get distinct leases"
echo "PEER=$IP2" >>"$WORK/console-in-real1"
echo "PEER=$IP1" >>"$WORK/console-in-real2"
for _ in $(seq 1 60); do
  grep -q '^PEER-DONE' "$WORK/console.log" && grep -q '^PEER-DONE' "$WORK/console2.log" && break; sleep 1; done
grep -E '^PEER-' "$WORK/console.log" "$WORK/console2.log" || true
grep -q '^PEER-BLOCKED' "$WORK/console.log" || fail "real1 reached or could not test real2"
grep -q '^PEER-BLOCKED' "$WORK/console2.log" || fail "real2 reached or could not test real1"
echo "ok: neither guest could ping the other (note: a drop is also what a broken ping looks like; ping to the gateway is not a control since the input chain drops ICMP)"
msks stop real2 | grep -q stopped || fail "stop real2"
msks rm real2 | grep -q deleted || fail "rm real2"

step "egress modes: static allow list, then interactive consent"
# static: only example.com:80 is allowed; other names are NXDOMAIN and a raw
# address gets no connection.
create_vm real3; ID3=$VMID
msks egress mode real3 static --allow example.com:80 | grep -q '"mode": "static"' || fail "set static mode"
attach_console real3 "$ID3" "$WORK/console3.log"
msks start real3 | grep -q running || fail "start real3"
for _ in $(seq 1 120); do grep -q NET-DONE "$WORK/console3.log" && break; sleep 1; done
echo "---- static guest report"; grep -E '^NET-(DNS|EGRESS|OTHER|RAWIP)' "$WORK/console3.log" || true; echo "----"
grep -q '^NET-DNS-OK' "$WORK/console3.log" || fail "static: the allow-listed name did not resolve"
grep -q '^NET-EGRESS-OK' "$WORK/console3.log" || fail "static: the allow-listed name was not reachable"
grep -q '^NET-OTHER-NXDOMAIN' "$WORK/console3.log" || fail "static: another name resolved"
grep -q '^NET-RAWIP-BLOCKED' "$WORK/console3.log" || fail "static: a raw address was reachable"
msks egress ls real3 | grep -q 'iana.org' || fail "static: the refused name left no trail"
echo "ok: static mode answered the allow list only, refused other names and raw addresses"
msks stop real3 | grep -q stopped || fail "stop real3"
msks rm real3 | grep -q deleted || fail "rm real3"
# interactive: a decider (auto allow, one answer) is attached before boot; the
# first connection (example.com) is allowed, the second (1.1.1.1) is refused.
create_vm real4; ID4=$VMID
msks egress mode real4 interactive | grep -q '"mode": "interactive"' || fail "set interactive mode"
attach_console real4 "$ID4" "$WORK/console4.log"
msks egress watch real4 --auto allow --duration 5m --count 1 >"$WORK/watch4.log" 2>&1 &
sleep 1
msks start real4 | grep -q running || fail "start real4"
for _ in $(seq 1 120); do grep -q NET-DONE "$WORK/console4.log" && break; sleep 1; done
echo "---- interactive guest report"; grep -E '^NET-(DNS|EGRESS|OTHER|RAWIP)' "$WORK/console4.log" || true; cat "$WORK/watch4.log" || true; echo "----"
grep -q '^NET-EGRESS-OK' "$WORK/console4.log" || fail "interactive: the decider's allow did not let the connection through"
grep -q '^NET-RAWIP-BLOCKED' "$WORK/console4.log" || fail "interactive: a second connection went through unasked"
msks egress ls real4 --decision allowed | grep -q '"decision": "allowed"' || fail "interactive: the verdict is not in the trail"
echo "ok: interactive mode held the connection for the decider and refused the unanswered one"
msks stop real4 | grep -q stopped || fail "stop real4"
msks rm real4 | grep -q deleted || fail "rm real4"

step "graceful stop (ACPI power button -> guest acpid -> poweroff)"
msks stop real1 | grep -q stopped || fail "stop did not report stopped"
msks ls | grep -q stopped || fail "ls does not show stopped"
echo "ok: guest powered off on the power button"

step "restart, reset, delete"
msks start real1 | grep -q running || fail "second start"
msks stop real1 | grep -q stopped || fail "second stop"
msks reset real1 | grep -q created || fail "reset"
msks rm real1 | grep -q deleted || fail "rm"
pgrep -f cloud-hypervisor >/dev/null && fail "a cloud-hypervisor process is still running"

printf '\nPASS: real microVM booted, answered on the console, stopped on the power button,\nrestarted, was reset and deleted through msksd (cloud-hypervisor %s, kernel %s).\n' "$CH_VERSION" "$KERNEL_TAG"
