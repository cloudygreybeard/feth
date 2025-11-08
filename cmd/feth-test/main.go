// feth-test: Simple test program for feth interfaces
//
// Usage: sudo go run ./cmd/feth-test
package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/cloudygreybeard/feth"
)

func main() {
	if os.Geteuid() != 0 {
		log.Fatal("This program requires root privileges. Run with sudo.")
	}

	fmt.Println("Creating feth interface pair...")

	iface, err := feth.New()
	if err != nil {
		log.Fatalf("Failed to create feth interface: %v", err)
	}
	defer iface.Close()

	fmt.Printf("Created: %s\n", iface)
	fmt.Printf("  Primary:  %s\n", iface.Name())
	fmt.Printf("  Peer:     %s\n", iface.PeerName())

	// Get MAC address
	mac, err := iface.HardwareAddr()
	if err != nil {
		log.Printf("Warning: failed to get MAC address: %v", err)
	} else {
		fmt.Printf("  MAC:      %s\n", mac)
	}

	// Get MTU
	mtu, err := iface.MTU()
	if err != nil {
		log.Printf("Warning: failed to get MTU: %v", err)
	} else {
		fmt.Printf("  MTU:      %d\n", mtu)
	}

	// Bring interface up
	fmt.Println("\nBringing interface up...")
	if err := iface.Up(); err != nil {
		log.Fatalf("Failed to bring interface up: %v", err)
	}

	fmt.Println("Interface is up. Check with: ifconfig", iface.Name())
	fmt.Println("\nPress Ctrl+C to destroy interface and exit...")

	// Wait for interrupt
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	fmt.Println("\nShutting down...")
}
