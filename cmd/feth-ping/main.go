// feth-ping: ICMP echo responder on a feth virtual interface.
//
// Creates a feth interface pair, assigns an IP address to the primary,
// and responds to ARP requests and ICMP echo requests. The host can
// ping the virtual address and see replies.
//
// Usage:
//
//	sudo go run ./cmd/feth-ping
//	# In another terminal:
//	ping 10.77.0.2
package main

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/cloudygreybeard/feth"
)

const (
	etherTypeARP  = 0x0806
	etherTypeIPv4 = 0x0800

	arpOpRequest = 1
	arpOpReply   = 2

	icmpEchoReply   = 0
	icmpEchoRequest = 8
)

var (
	virtualIP  = net.IP{10, 77, 0, 2}
	virtualMAC = net.HardwareAddr{0x02, 0x66, 0x65, 0x74, 0x68, 0x01}
	hostIP     = net.IP{10, 77, 0, 1}
)

func main() {
	if os.Geteuid() != 0 {
		log.Fatal("requires root privileges")
	}

	iface, err := feth.New()
	if err != nil {
		log.Fatalf("feth.New: %v", err)
	}
	defer iface.Close()

	if err := iface.Up(); err != nil {
		log.Fatalf("Up: %v", err)
	}

	// Assign host IP to the primary so the kernel installs a subnet route
	// and ARPs for other addresses in the /24.
	cmd := exec.Command("ifconfig", iface.Name(), "inet",
		hostIP.String(), "netmask", "255.255.255.0")
	if out, err := cmd.CombinedOutput(); err != nil {
		log.Fatalf("ifconfig: %v: %s", err, out)
	}

	// Pre-populate the host's ARP table with a gratuitous ARP so that
	// the first ping can be sent immediately without ARP resolution delay.
	sendGratuitousARP(iface)

	fmt.Printf("Interface:  %s\n", iface.Name())
	fmt.Printf("Host IP:    %s (on %s)\n", hostIP, iface.Name())
	fmt.Printf("Virtual IP: %s (responded by this program)\n", virtualIP)
	fmt.Printf("\nTry: ping %s\n", virtualIP)
	fmt.Printf("Press Ctrl+C to exit.\n\n")

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigChan
		fmt.Println("\nshutting down")
		iface.Close()
		os.Exit(0)
	}()

	serve(iface)
}

func sendGratuitousARP(iface *feth.Interface) {
	reply := make([]byte, 42)
	// Ethernet: broadcast
	reply[0], reply[1], reply[2], reply[3], reply[4], reply[5] = 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
	copy(reply[6:12], virtualMAC)
	binary.BigEndian.PutUint16(reply[12:14], etherTypeARP)
	// ARP reply: "virtualIP is at virtualMAC"
	binary.BigEndian.PutUint16(reply[14:16], 1)      // hardware: Ethernet
	binary.BigEndian.PutUint16(reply[16:18], 0x0800) // protocol: IPv4
	reply[18] = 6                                     // hw size
	reply[19] = 4                                     // proto size
	binary.BigEndian.PutUint16(reply[20:22], arpOpReply)
	copy(reply[22:28], virtualMAC)
	copy(reply[28:32], virtualIP.To4())
	// Target: broadcast / hostIP
	reply[32], reply[33], reply[34], reply[35], reply[36], reply[37] = 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
	copy(reply[38:42], hostIP.To4())
	iface.Write(reply)
}

func serve(iface *feth.Interface) {
	buf := make([]byte, 1522)
	for {
		n, err := iface.Read(buf)
		if err != nil {
			log.Printf("read: %v", err)
			return
		}
		if n < 14 {
			continue
		}

		etherType := binary.BigEndian.Uint16(buf[12:14])
		switch etherType {
		case etherTypeARP:
			handleARP(iface, buf[:n])
		case etherTypeIPv4:
			handleIPv4(iface, buf[:n])
		}
	}
}

func handleARP(iface *feth.Interface, frame []byte) {
	if len(frame) < 42 {
		return
	}
	arp := frame[14:]
	op := binary.BigEndian.Uint16(arp[6:8])
	if op != arpOpRequest {
		return
	}

	targetIP := net.IP(arp[24:28])
	if !targetIP.Equal(virtualIP) {
		return
	}

	senderMAC := arp[8:14]
	senderIP := arp[14:18]

	fmt.Printf("ARP who-has %s? tell %s\n", targetIP, net.IP(senderIP))

	// Build ARP reply
	reply := make([]byte, 42)
	// Ethernet header
	copy(reply[0:6], senderMAC)
	copy(reply[6:12], virtualMAC)
	binary.BigEndian.PutUint16(reply[12:14], etherTypeARP)
	// ARP payload
	binary.BigEndian.PutUint16(reply[14:16], 1)    // hardware type: Ethernet
	binary.BigEndian.PutUint16(reply[16:18], 0x0800) // protocol type: IPv4
	reply[18] = 6                                    // hardware size
	reply[19] = 4                                    // protocol size
	binary.BigEndian.PutUint16(reply[20:22], arpOpReply)
	copy(reply[22:28], virtualMAC)   // sender MAC
	copy(reply[28:32], virtualIP)    // sender IP
	copy(reply[32:38], senderMAC)    // target MAC
	copy(reply[38:42], senderIP)     // target IP

	iface.Write(reply)
}

func handleIPv4(iface *feth.Interface, frame []byte) {
	if len(frame) < 34 {
		return
	}
	ipHdr := frame[14:]
	ihl := int(ipHdr[0]&0x0f) * 4
	if len(ipHdr) < ihl+8 {
		return
	}
	protocol := ipHdr[9]
	if protocol != 1 { // ICMP
		return
	}

	dstIP := net.IP(ipHdr[16:20])
	if !dstIP.Equal(virtualIP) {
		return
	}

	icmp := ipHdr[ihl:]
	if icmp[0] != icmpEchoRequest {
		return
	}

	srcIP := net.IP(ipHdr[12:16])
	srcMAC := frame[6:12]
	id := binary.BigEndian.Uint16(icmp[4:6])
	seq := binary.BigEndian.Uint16(icmp[6:8])
	fmt.Printf("ICMP echo-request from %s id=%d seq=%d\n", srcIP, id, seq)

	// Build ICMP echo reply by modifying the frame in place.
	reply := make([]byte, len(frame))
	copy(reply, frame)

	// Swap Ethernet addresses
	copy(reply[0:6], srcMAC)
	copy(reply[6:12], virtualMAC)

	// Swap IP addresses
	ipReply := reply[14:]
	copy(ipReply[12:16], virtualIP)
	copy(ipReply[16:20], srcIP)

	// Set TTL
	ipReply[8] = 64

	// Recompute IP checksum
	ipReply[10] = 0
	ipReply[11] = 0
	ipCksum := checksum(ipReply[:ihl])
	binary.BigEndian.PutUint16(ipReply[10:12], ipCksum)

	// ICMP: change type to echo reply, recompute checksum
	icmpReply := ipReply[ihl:]
	icmpReply[0] = icmpEchoReply
	icmpReply[2] = 0
	icmpReply[3] = 0
	icmpCksum := checksum(icmpReply)
	binary.BigEndian.PutUint16(icmpReply[2:4], icmpCksum)

	iface.Write(reply)
}

func checksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}
