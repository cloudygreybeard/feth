// Package feth provides TAP-like virtual Ethernet interfaces on macOS
// using the undocumented feth (fake Ethernet) interface.
//
// Unlike conventional TAP devices which require kernel extensions on macOS,
// feth interfaces are built into the operating system and can be created
// with root privileges without any additional drivers or entitlements.
//
// The feth interface works by creating a pair of virtual Ethernet devices
// that are "peered" together. One device (the primary) is exposed to the
// host network stack, while the other (the peer) is used for packet I/O.
package feth

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
)

// Interface represents a feth TAP device pair.
type Interface struct {
	name     string // Primary interface name (e.g., "feth0")
	peerName string // Peer interface name (e.g., "feth1")

	ndrvFD int // NDRV socket for sending packets
	bpfFD  int // BPF device for receiving packets

	readBuf  []byte   // persistent BPF read buffer (allocated once)
	pktQueue [][]byte // buffered frames from multi-packet BPF reads

	mu     sync.Mutex
	closed bool
}

// New creates a new feth interface pair.
// The interface names are automatically assigned (feth0, feth1, etc.).
// Requires root privileges.
func New() (*Interface, error) {
	return NewNamed("", "")
}

// NewNamed creates a new feth interface pair with specific names.
// If either name is empty, it will be automatically assigned.
// Names must start with "feth".
// Requires root privileges.
func NewNamed(name, peerName string) (*Interface, error) {
	return newFeth(name, peerName)
}

// Name returns the primary interface name.
func (i *Interface) Name() string {
	return i.name
}

// PeerName returns the peer interface name.
func (i *Interface) PeerName() string {
	return i.peerName
}

// HardwareAddr returns the MAC address of the primary interface.
func (i *Interface) HardwareAddr() (net.HardwareAddr, error) {
	iface, err := net.InterfaceByName(i.name)
	if err != nil {
		return nil, err
	}
	return iface.HardwareAddr, nil
}

// SetHardwareAddr sets the MAC address of the primary interface.
func (i *Interface) SetHardwareAddr(addr net.HardwareAddr) error {
	if len(addr) != 6 {
		return errors.New("MAC address must be 6 bytes")
	}
	return i.setLLAddr(addr)
}

// MTU returns the Maximum Transmission Unit of the interface.
func (i *Interface) MTU() (int, error) {
	iface, err := net.InterfaceByName(i.name)
	if err != nil {
		return 0, err
	}
	return iface.MTU, nil
}

// SetMTU sets the Maximum Transmission Unit of the interface.
func (i *Interface) SetMTU(mtu int) error {
	return i.setMTU(mtu)
}

// Up brings the interface up.
func (i *Interface) Up() error {
	return i.setState(true)
}

// Down brings the interface down.
func (i *Interface) Down() error {
	return i.setState(false)
}

// Read reads a single Ethernet frame from the interface.
// The frame includes the full Ethernet header.
func (i *Interface) Read(buf []byte) (int, error) {
	i.mu.Lock()
	if i.closed {
		i.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	i.mu.Unlock()

	return i.recv(buf)
}

// Write writes a single Ethernet frame to the interface.
// The frame must include the full Ethernet header.
func (i *Interface) Write(buf []byte) (int, error) {
	i.mu.Lock()
	if i.closed {
		i.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	i.mu.Unlock()

	return i.send(buf)
}

// SetNonBlocking sets whether Read operations should be non-blocking.
func (i *Interface) SetNonBlocking(nonblocking bool) error {
	return i.setNonBlocking(nonblocking)
}

// Close destroys the feth interface pair.
func (i *Interface) Close() error {
	i.mu.Lock()
	defer i.mu.Unlock()

	if i.closed {
		return nil
	}
	i.closed = true

	return i.destroy()
}

// String returns a description of the interface.
func (i *Interface) String() string {
	return fmt.Sprintf("feth{name:%s, peer:%s}", i.name, i.peerName)
}
