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

cleanup() {
  [ -n "$PORTDROP_PID" ] && sudo kill -INT "$PORTDROP_PID" 2>/dev/null || true
  [ -n "$FILTER_PID" ] && sudo kill -INT "$FILTER_PID" 2>/dev/null || true
  [ -n "$HTTP1" ] && kill "$HTTP1" 2>/dev/null || true
  [ -n "$HTTP2" ] && kill "$HTTP2" 2>/dev/null || true
}
trap cleanup EXIT

say "build: clang for the two BPF objects, go for the two loaders"
make
ls -l bpf/portdrop.bpf.o bpf/processfilter.bpf.o bin/portdrop bin/processfilter

say "two listeners, 4040 and 8080"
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
# The traffic goes to this host's own address rather than 127.0.0.1: loopback
# delivery happens inside the same syscall, so a drop on the egress hook is not
# a fair test of a cgroup/skb program.
HOST_IP=$(hostname -I | awk '{print $1}')
echo "  this host: $HOST_IP"
sudo mkdir -p /sys/fs/cgroup/demo
cat > /tmp/myprocess_client.py <<'PY'
import os
import urllib.request

host = os.environ.get("HOST_IP", "127.0.0.1")
print("    comm=%s cgroup=%s host=%s" % (open("/proc/self/comm").read().strip(), open("/proc/self/cgroup").read().strip(), host))

for port in (4040, 8080):
    try:
        with urllib.request.urlopen(f"http://{host}:{port}/", timeout=3) as r:
            print(f"    myprocess -> {port}: HTTP {r.status}")
    except Exception as exc:
        print(f"    myprocess -> {port}: {type(exc).__name__}: {exc}")
PY
# comm is the basename of the binary, so the client runs as a copy called myprocess.
sudo cp "$(command -v python3)" /tmp/myprocess
echo "  the same client, run by a process outside the cgroup, can still reach both:"
HOST_IP="$HOST_IP" python3 /tmp/myprocess_client.py

sudo ./bin/processfilter -cgroup /sys/fs/cgroup/demo -comm myprocess -port 4040 &
FILTER_PID=$!
sleep 4
echo "  now inside the cgroup, as myprocess, with 4040 the one allowed port:"
sudo env HOST_IP="$HOST_IP" bash -c 'echo $$ > /sys/fs/cgroup/demo/cgroup.procs; exec /tmp/myprocess /tmp/myprocess_client.py'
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
