# AccuKnox Golang trainee assignment: eBPF packet dropping

Three problem statements: drop TCP traffic to one port with eBPF, do the same but
only for a named process, and explain a Go concurrency snippet.

```
bpf/portdrop.bpf.c          problem 1: tc classifier, port comes from a map
bpf/processfilter.bpf.c     problem 2: cgroup/skb egress, filtered by process name
cmd/portdrop/main.go        loader: attaches the classifier, sets the port, counts drops
cmd/processfilter/main.go   loader: attaches to a cgroup, sets the process and port
snippet/original            problem 3, the code as given
snippet/withwait            same code plus a sleep, which makes HERE1 print
snippet/nobuffer            what the channel buffer is for
docs/problem3-explanation.md  problem 3 answered, with the real output
Makefile
```

## Build

```bash
make            # clang builds the two .o files, go builds bin/portdrop and bin/processfilter
make build      # Go binaries only
```

Needs `clang` with the BPF target, `llvm`, `libbpf-dev` and kernel headers, then Go
1.21+. Everything privileged needs root (or CAP_BPF plus CAP_NET_ADMIN).

## Problem 1: drop TCP packets on a port

```bash
sudo ./bin/portdrop -iface eth0 -port 4040 -direction egress
# in another terminal:
curl --max-time 3 http://<host>:4040/     # times out, packets are dropped
curl --max-time 3 http://<host>:80/       # unaffected
```

The port is not compiled in. The program looks it up in `target_port`, and the
loader writes the flag value there before attaching, so changing the port is a map
write, not a rebuild. Drops are counted in a per-CPU map and printed every two
seconds.

`-direction ingress` attaches to the ingress hook instead, which drops packets
arriving at that port rather than leaving it.

## Problem 2: drop everything for one process except one port

```bash
sudo ./bin/processfilter -cgroup /sys/fs/cgroup/demo -comm myprocess -port 4040
```

Then anything in that cgroup whose `comm` is `myprocess` can reach TCP 4040 and
nothing else; every other TCP port, and UDP except DNS, is dropped for that process
only. Traffic from other processes is untouched.

Why a cgroup program and not a tc classifier: **a tc classifier sees packets, not
tasks.** There is no current task on that path, so `bpf_get_current_comm()` cannot
answer "which process sent this". A `cgroup/skb` program runs on the `sendmsg` path
in the sending task's context, which is exactly the question being asked. The
trade-off is scope: the program applies to a cgroup, so the process has to be put
there, and packets the process never sends through the socket layer (or forwarded
traffic) are not covered.

`-allow-dns=false` also blocks UDP/53 for that process, at the cost of breaking name
resolution; it defaults to true so the demo does not look broken for an unrelated
reason.

## Problem 3

`docs/problem3-explanation.md` answers all five questions. The two runnable
variants:

```bash
go run ./snippet/original     # prints Hello only
go run ./snippet/withwait     # prints Hello, then HERE1
```

## What I verified, and what I could not

Verified here: both Go loaders build and pass `go vet`; the three snippet variants
run, and the outputs in `docs/problem3-explanation.md` are the real ones from this
machine (Go 1.26, Linux 6.1).

Not verified here: the two BPF objects were **not compiled and not loaded**. This
environment has no clang, no `libbpf-dev`, and the session is unprivileged, so
neither `make` nor a privileged `bpf()` load is possible. The C is written against
the standard helpers and the verifier rules I know (bounded packet reads, explicit
IP header length, unrolled byte comparison), but treat it as reviewed code rather
than demonstrated code until it runs on a machine with clang and root. The first
thing to check on that machine is `make bpf`; the second is that the verifier
accepts `processfilter`, whose unrolled loop is the part most likely to need a
tweak.

## Recording the demo (terminal)

1. `make` and show the two `.o` files exist.
2. Start a listener: `python3 -m http.server 4040` in one pane, `python3 -m
   http.server 8080` in another.
3. `curl localhost:4040` and `curl localhost:8080`: both answer.
4. `sudo ./bin/portdrop -iface lo -port 4040` and leave it running.
5. `curl --max-time 3 localhost:4040` now hangs and times out; `curl localhost:8080`
   still answers; the counter in the portdrop pane climbs. Say out loud that the
   port came from the flag, not from the compiled program, and run it again with
   `-port 8080` to show 8080 stop answering instead.
6. `sudo ./bin/processfilter -cgroup /sys/fs/cgroup/demo -comm myprocess -port 4040`
   and show the named process losing every port but 4040 while another process is
   unaffected.
7. Close on problem 3: run `go run ./snippet/original` (Hello only), then
   `go run ./snippet/withwait` (Hello, HERE1), and say in one sentence that main
   returned before the worker ran, so the program exited and killed the goroutine.
