#!/usr/bin/env bash
# The demo from the README, run end to end on a host that has clang and root.
# Nothing here is staged: every line is the real command, and the output is
# whatever the kernel actually did.
#
# -e matters: a failed build must fail this script, so the job goes red instead
# of producing a recording of a demo that never ran. The few commands that are
# allowed to fail (a curl that should time out, a kill of an already-dead
# process) say so explicitly with || true or an echo fallback.
set -eu

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

PORTDROP_PID=""
FILTER_PID=""
HTTP1=""
HTTP2=""
SRV_NS=aether-srv
CLI_NS=aether-cli
SRV_IP=10.200.1.1
CLI_IP=10.200.1.2
CG=/sys/fs/cgroup/aether-client

cleanup_ns() {
  sudo ip netns del "$SRV_NS" 2>/dev/null || true
  sudo ip netns del "$CLI_NS" 2>/dev/null || true
  sudo rmdir "$CG" 2>/dev/null || true
}

cleanup() {
  [ -n "$PORTDROP_PID" ] && sudo kill -INT "$PORTDROP_PID" 2>/dev/null || true
  [ -n "$FILTER_PID" ] && sudo kill -INT "$FILTER_PID" 2>/dev/null || true
  [ -n "$HTTP1" ] && kill "$HTTP1" 2>/dev/null || true
  [ -n "$HTTP2" ] && kill "$HTTP2" 2>/dev/null || true
}
trap 'cleanup; cleanup_ns' EXIT

say "build: clang for the two BPF objects, go for the two loaders"
make
ls -l bpf/portdrop.bpf.o bpf/processfilter.bpf.o bin/portdrop bin/processfilter

say "two listeners on this host, 4040 and 8080"
python3 -m http.server 4040 >/dev/null 2>&1 &
HTTP1=$!
python3 -m http.server 8080 >/dev/null 2>&1 &
HTTP2=$!
sleep 2
curl -s -o /dev/null -w '  localhost:4040 -> HTTP %{http_code}\n' --max-time 3 http://localhost:4040/ || echo "  localhost:4040 -> no answer"
curl -s -o /dev/null -w '  localhost:8080 -> HTTP %{http_code}\n' --max-time 3 http://localhost:8080/ || echo "  localhost:8080 -> no answer"

say "problem 1: portdrop on loopback, port 4040 taken from the flag"
sudo ./bin/portdrop -iface lo -port 4040 -direction egress &
PORTDROP_PID=$!
sleep 4
echo "  curl with a 3s cap, 4040 first:"
curl -s -o /dev/null -w '  localhost:4040 -> HTTP %{http_code}\n' --max-time 3 http://localhost:4040/ || echo "  localhost:4040 -> timed out, the packets were dropped"
echo "  and 8080, which the program does not touch:"
curl -s -o /dev/null -w '  localhost:8080 -> HTTP %{http_code}\n' --max-time 3 http://localhost:8080/ || echo "  localhost:8080 -> no answer"
sleep 3
sudo kill -INT "$PORTDROP_PID" || true
wait "$PORTDROP_PID" 2>/dev/null || true
PORTDROP_PID=""

say "same binary, same object, -port 8080 this time: the port is a map write, not a rebuild"
sudo ./bin/portdrop -iface lo -port 8080 -direction egress &
PORTDROP_PID=$!
sleep 4
curl -s -o /dev/null -w '  localhost:4040 -> HTTP %{http_code}\n' --max-time 3 http://localhost:4040/ || echo "  localhost:4040 -> no answer"
curl -s -o /dev/null -w '  localhost:8080 -> HTTP %{http_code}\n' --max-time 3 http://localhost:8080/ || echo "  localhost:8080 -> timed out, the packets were dropped"
sleep 3
sudo kill -INT "$PORTDROP_PID" || true
wait "$PORTDROP_PID" 2>/dev/null || true
PORTDROP_PID=""

say "problem 2: cgroup/skb egress, only the process named myprocess is policed"
# Two namespaces joined by a veth pair. The client's packets really leave its
# namespace and cross the wire, so the egress hook is on the path. A same-host
# test cannot show this: a packet to the host's own address is delivered over
# loopback inside the same syscall, before the hook can stop it.
sudo ip netns add "$SRV_NS"
sudo ip netns add "$CLI_NS"
sudo ip link add veth-srv type veth peer name veth-cli
sudo ip link set veth-srv netns "$SRV_NS"
sudo ip link set veth-cli netns "$CLI_NS"
sudo ip -n "$SRV_NS" addr add "$SRV_IP/24" dev veth-srv
sudo ip -n "$SRV_NS" link set veth-srv up
sudo ip -n "$SRV_NS" link set lo up
sudo ip -n "$CLI_NS" addr add "$CLI_IP/24" dev veth-cli
sudo ip -n "$CLI_NS" link set veth-cli up
sudo ip -n "$CLI_NS" link set lo up
echo "  $SRV_NS ($SRV_IP) <-> $CLI_NS ($CLI_IP), joined by a veth pair"

cat > /tmp/myprocess_client.py <<'CLIENT'
import os
import urllib.request

host = os.environ["HOST_IP"]
print("    comm=%s cgroup=%s -> %s" % (
    open("/proc/self/comm").read().strip(),
    open("/proc/self/cgroup").read().strip(),
    host,
))

for port in (4040, 8080):
    try:
        with urllib.request.urlopen(f"http://{host}:{port}/", timeout=3) as r:
            print(f"    myprocess -> {port}: HTTP {r.status}")
    except Exception as exc:
        print(f"    myprocess -> {port}: {type(exc).__name__}: {exc}")
CLIENT

# comm is the basename of the binary, so the client runs as a copy called myprocess.
sudo cp "$(command -v python3)" /tmp/myprocess
sudo mkdir -p "$CG"
# The cgroup move happens before entering the namespace: ip netns exec builds a
# private mount namespace, and the cgroup files are not reachable from inside it.
printf '#!/bin/bash\nset -e\necho $$ > %s/cgroup.procs\nexec ip netns exec %s env HOST_IP=%s /tmp/myprocess /tmp/myprocess_client.py\n' "$CG" "$CLI_NS" "$SRV_IP" > /tmp/in_ns.sh
sudo chmod +x /tmp/in_ns.sh
sudo ls -l "$CG" | head -3

sudo ip netns exec "$SRV_NS" python3 -m http.server 4040 >/dev/null 2>&1 &
HTTP1=$!
sudo ip netns exec "$SRV_NS" python3 -m http.server 8080 >/dev/null 2>&1 &
HTTP2=$!
sleep 3
echo "  listeners in $SRV_NS:"
sudo ip netns exec "$SRV_NS" ss -ltn 2>/dev/null | grep -E ':(4040|8080)' || true

echo "  before the filter, the client in $CLI_NS, as myprocess, reaches both ports:"
sudo bash /tmp/in_ns.sh

sudo ./bin/processfilter -cgroup "$CG" -comm myprocess -port 4040 &
FILTER_PID=$!
sleep 4
echo "  after the filter, on the same cgroup: only 4040 should answer"
sudo bash /tmp/in_ns.sh
sleep 3
sudo kill -INT "$FILTER_PID" || true
wait "$FILTER_PID" 2>/dev/null || true
FILTER_PID=""

say "problem 3: the goroutine, with and without the wait"
echo "  original:"
go run ./snippet/original
echo "  same code with a 50ms sleep before main returns:"
go run ./snippet/withwait
echo "  HERE1 only shows up once main lives long enough for the worker to run."

say "done"
# asciinema exits 0 even when the recorded command fails, so the workflow checks
# for this marker instead of trusting its exit status.
touch /tmp/demo.ok
