//go:build !darwin

package feth

import (
	"errors"
	"net"
)

var errNotSupported = errors.New("feth interfaces are only supported on macOS")

func newFeth(name, peerName string) (*Interface, error) {
	return nil, errNotSupported
}

func (i *Interface) send(buf []byte) (int, error) {
	return 0, errNotSupported
}

func (i *Interface) recv(buf []byte) (int, error) {
	return 0, errNotSupported
}

func (i *Interface) setState(up bool) error {
	return errNotSupported
}

func (i *Interface) setMTU(mtu int) error {
	return errNotSupported
}

func (i *Interface) setLLAddr(addr net.HardwareAddr) error {
	return errNotSupported
}

func (i *Interface) setNonBlocking(nonblocking bool) error {
	return errNotSupported
}

func (i *Interface) destroy() error {
	return errNotSupported
}
