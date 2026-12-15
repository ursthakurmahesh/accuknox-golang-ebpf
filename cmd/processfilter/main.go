// processfilter loads bpf/processfilter.bpf.o and attaches it to a cgroup, so
// that one named process can reach exactly one TCP port and nothing else.
//
//	sudo ./processfilter -cgroup /sys/fs/cgroup/demo -comm myprocess -port 4040
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sort"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

type processFilterObjects struct {
	TargetComm  *ebpf.Map     `ebpf:"target_comm"`
	AllowedPort *ebpf.Map     `ebpf:"allowed_port"`
	AllowDNS    *ebpf.Map     `ebpf:"allow_dns"`
	DropCount   *ebpf.Map     `ebpf:"drop_count"`
	PortStats   *ebpf.Map     `ebpf:"port_stats"`
	Program     *ebpf.Program `ebpf:"processfilter"`
}

func main() {
	var (
		cgroupPath = flag.String("cgroup", "/sys/fs/cgroup", "cgroup v2 path to attach to")
		comm       = flag.String("comm", "myprocess", "process name as it appears in /proc/PID/comm")
		port       = flag.Uint("port", 4040, "the one TCP port this process may still reach")
		allowDNS   = flag.Bool("allow-dns", true, "keep letting the process resolve names on UDP/53")
		object     = flag.String("object", "bpf/processfilter.bpf.o", "compiled BPF object file")
		interval   = flag.Duration("stats", 2*time.Second, "how often to print the drop counter, 0 to stay quiet")
	)
	flag.Parse()

	if len(*comm) > 15 {
		// The kernel truncates comm to 15 characters plus a NUL, so a longer
		// name can never match and the program would police nobody.
		log.Fatalf("process name %q is longer than 15 characters; comm is truncated to 15, so it would never match", *comm)
	}
	if *port > 65535 {
		log.Fatalf("port %d is not a TCP port", *port)
	}

	spec, err := ebpf.LoadCollectionSpec(*object)
	if err != nil {
		log.Fatalf("read %s: %v (run make first)", *object, err)
	}

	var objs processFilterObjects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			log.Fatalf("verifier rejected the program: %+v", verr)
		}
		log.Fatalf("load: %v (are you root, or does this kernel allow BPF?)", err)
	}
	defer objs.Program.Close()
	defer objs.TargetComm.Close()
	defer objs.AllowedPort.Close()
	defer objs.AllowDNS.Close()
	defer objs.DropCount.Close()
	defer objs.PortStats.Close()

	var name [16]byte
	copy(name[:], *comm)
	if err := objs.TargetComm.Put(uint32(0), name); err != nil {
		log.Fatalf("set process name: %v", err)
	}
	if err := objs.AllowedPort.Put(uint32(0), uint16(*port)); err != nil {
		log.Fatalf("set allowed port: %v", err)
	}
	var dns uint32
	if *allowDNS {
		dns = 1
	}
	if err := objs.AllowDNS.Put(uint32(0), dns); err != nil {
		log.Fatalf("set dns flag: %v", err)
	}

	cg, err := link.AttachCgroup(link.CgroupOptions{
		Path:    *cgroupPath,
		Attach:  ebpf.AttachCGroupInetEgress,
		Program: objs.Program,
	})
	if err != nil {
		log.Fatalf("attach to %s: %v (is it a cgroup v2 mount, and are you root?)", *cgroupPath, err)
	}
	defer cg.Close()

	fmt.Println(fmt.Sprintf("%q may reach TCP port %d and nothing else, dns allowed: %v. Ctrl-C to stop.", *comm, *port, *allowDNS))

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	ticker := time.NewTicker(*interval)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			fmt.Println(fmt.Sprintf("detached, %d packets dropped in total", readCounter(objs.DropCount)))
			return
		case <-ticker.C:
			if *interval > 0 {
				fmt.Println(fmt.Sprintf("dropped %d packets so far", readCounter(objs.DropCount)))
				printPortStats(objs.PortStats)
			}
		}
	}
}

func readCounter(m *ebpf.Map) uint64 {
	var perCPU []uint64
	if err := m.Lookup(uint32(0), &perCPU); err != nil {
		return 0
	}
	var total uint64
	for _, value := range perCPU {
		total += value
	}
	return total
}

// printPortStats shows, per destination port, how many packets the policed
// process sent and how many were dropped. It is a diagnostic: it answers "which
// flow is being dropped" without guessing.
func printPortStats(m *ebpf.Map) {
	var key uint16
	var stat struct {
		Seen    uint64
		Dropped uint64
	}
	var rows []string
	iter := m.Iterate()
	for iter.Next(&key, &stat) {
		rows = append(rows, fmt.Sprintf("    port %d: %d sent, %d dropped", key, stat.Seen, stat.Dropped))
	}
	sort.Strings(rows)
	for _, row := range rows {
		fmt.Println(row)
	}
}
