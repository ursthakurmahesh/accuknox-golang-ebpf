// portdrop loads bpf/portdrop.bpf.o and attaches it as a tc classifier, with the
// target port taken from a flag instead of compiled into the program.
//
//	sudo ./portdrop -iface eth0 -port 4040 -direction egress
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type portdropObjects struct {
	TargetPort *ebpf.Map     `ebpf:"target_port"`
	DropCount  *ebpf.Map     `ebpf:"drop_count"`
	Program    *ebpf.Program `ebpf:"portdrop"`
}

func main() {
	var (
		iface     = flag.String("iface", "eth0", "interface to attach the classifier to")
		port      = flag.Uint("port", 4040, "TCP destination port to drop")
		direction = flag.String("direction", "egress", "egress or ingress")
		object    = flag.String("object", "bpf/portdrop.bpf.o", "compiled BPF object file")
		interval  = flag.Duration("stats", 2*time.Second, "how often to print the drop counter, 0 to stay quiet")
	)
	flag.Parse()

	if *port > 65535 {
		log.Fatalf("port %d is not a TCP port", *port)
	}

	ifaceLink, err := netlink.LinkByName(*iface)
	if err != nil {
		log.Fatalf("interface %q: %v", *iface, err)
	}
	ifindex := ifaceLink.Attrs().Index

	spec, err := ebpf.LoadCollectionSpec(*object)
	if err != nil {
		log.Fatalf("read %s: %v (run make first)", *object, err)
	}

	var objs portdropObjects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			log.Fatalf("verifier rejected the program: %+v", verr)
		}
		log.Fatalf("load: %v (are you root, or does this kernel allow BPF?)", err)
	}
	defer objs.Program.Close()
	defer objs.TargetPort.Close()
	defer objs.DropCount.Close()

	// The point of the map: change the port without touching the program.
	if err := objs.TargetPort.Put(uint32(0), uint16(*port)); err != nil {
		log.Fatalf("set target port: %v", err)
	}

	parent := uint32(netlink.HANDLE_MIN_EGRESS)
	switch *direction {
	case "egress":
	case "ingress":
		parent = netlink.HANDLE_MIN_INGRESS
	default:
		log.Fatalf("direction must be egress or ingress, got %q", *direction)
	}

	if err := addClsact(ifindex); err != nil {
		log.Fatalf("add clsact qdisc: %v", err)
	}

	filter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: ifindex,
			Parent:    parent,
			Handle:    netlink.MakeHandle(0, 1),
			Priority:  1,
			Protocol:  unix.ETH_P_ALL,
		},
		Fd:           objs.Program.FD(),
		Name:         "portdrop",
		DirectAction: true,
	}
	if err := netlink.FilterAdd(filter); err != nil {
		log.Fatalf("attach filter: %v", err)
	}

	fmt.Println(fmt.Sprintf("dropping TCP dport %d on %s %s, Ctrl-C to stop", *port, *iface, *direction))

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	ticker := time.NewTicker(*interval)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			// Detach cleanly so a second run does not stack filters.
			_ = netlink.FilterDel(filter)
			fmt.Println(fmt.Sprintf("detached, %d packets dropped in total", readCounter(objs.DropCount)))
			return
		case <-ticker.C:
			if *interval > 0 {
				fmt.Println(fmt.Sprintf("dropped %d packets so far", readCounter(objs.DropCount)))
			}
		}
	}
}

func addClsact(ifindex int) error {
	qdisc := &netlink.Clsact{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: ifindex,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
	}
	err := netlink.QdiscAdd(qdisc)
	// Already present from an earlier run is the common case, not a failure.
	if errors.Is(err, os.ErrExist) || errors.Is(err, syscall.EEXIST) {
		return nil
	}
	return err
}

// readCounter sums the per-CPU values into one number.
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
