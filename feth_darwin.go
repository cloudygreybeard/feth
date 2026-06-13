//go:build darwin

package feth

/*
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <net/if.h>
#include <net/bpf.h>
#include <net/ndrv.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <stdlib.h>
#include <stdio.h>

// Constants
#define AF_NDRV 27

// IOCTL commands
#define SIOCIFCREATE  _IOWR('i', 120, struct ifreq)
#define SIOCIFDESTROY _IOW('i', 121, struct ifreq)
#define SIOCSDRVSPEC  _IOW('i', 123, struct ifdrv)
#define SIOCSIFLLADDR _IOW('i', 60, struct ifreq)

#define IF_FAKE_S_CMD_SET_PEER 1

// if_fake_request - from XNU source
struct if_fake_request {
    uint64_t iffr_reserved[4];
    union {
        char iffru_buf[128];
        char iffru_peer_name[IFNAMSIZ];
    } iffr_u;
};

// Helper to get last error
static int get_errno(void) {
    return errno;
}

// Force feth to use legacy (synchronous) output mode. The kernel's default
// TXSTART mode enqueues frames and relies on a worker thread to drain them,
// which can fail to deliver promptly. Legacy mode calls feth_output directly
// from dlil_output, providing deterministic frame delivery.
// Must be called before interface creation (sysctl is read at attach time).
static int set_feth_legacy_mode(void) {
    int val = 0;
    size_t len = sizeof(val);
    return sysctlbyname("net.link.fake.txstart", NULL, NULL, &val, len);
}

// Create an feth interface using AF_INET socket (like ifconfig does)
static int create_feth(int sockfd, char *name) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);

    if (ioctl(sockfd, SIOCIFCREATE, &ifr) < 0) {
        return -1;
    }

    // Copy back the actual interface name
    strncpy(name, ifr.ifr_name, IFNAMSIZ);
    return 0;
}

// Destroy an feth interface
static int destroy_feth(int sockfd, const char *name) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);

    return ioctl(sockfd, SIOCIFDESTROY, &ifr);
}

// Peer two feth interfaces together
static int peer_feth(int sockfd, const char *name, const char *peer_name) {
    struct if_fake_request fake_req;
    memset(&fake_req, 0, sizeof(fake_req));
    strncpy(fake_req.iffr_u.iffru_peer_name, peer_name, IFNAMSIZ - 1);

    struct ifdrv drv;
    memset(&drv, 0, sizeof(drv));
    strncpy(drv.ifd_name, name, IFNAMSIZ - 1);
    drv.ifd_cmd = IF_FAKE_S_CMD_SET_PEER;
    drv.ifd_len = sizeof(fake_req);
    drv.ifd_data = &fake_req;

    return ioctl(sockfd, SIOCSDRVSPEC, &drv);
}

// Create management socket (AF_INET, SOCK_DGRAM - like ifconfig)
static int create_mgmt_socket(void) {
    return socket(AF_INET, SOCK_DGRAM, 0);
}

// Create NDRV socket for raw packet I/O
static int create_ndrv_socket(void) {
    return socket(AF_NDRV, SOCK_RAW, 0);
}

// Bind and connect NDRV socket to interface for raw frame I/O.
static int bind_ndrv(int sockfd, const char *name) {
    struct sockaddr_ndrv addr;
    memset(&addr, 0, sizeof(addr));
    addr.snd_len = sizeof(addr);
    addr.snd_family = AF_NDRV;
    strncpy((char*)addr.snd_name, name, IFNAMSIZ - 1);

    if (bind(sockfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        return -1;
    }

    return connect(sockfd, (struct sockaddr*)&addr, sizeof(addr));
}

// Open a BPF device
static int open_bpf(void) {
    // Try /dev/bpf first (cloning device on modern macOS)
    int fd = open("/dev/bpf", O_RDWR | O_CLOEXEC);
    if (fd >= 0) {
        return fd;
    }

    // Fall back to numbered devices
    char path[32];
    for (int i = 1; i < 256; i++) {
        snprintf(path, sizeof(path), "/dev/bpf%d", i);
        fd = open(path, O_RDWR | O_CLOEXEC);
        if (fd >= 0) {
            return fd;
        }
        if (errno != EBUSY) {
            return -1;
        }
    }

    errno = ENOENT;
    return -1;
}

// Configure BPF device on the peer interface (matching ZeroTier's proven
// architecture). BIOCSSEESENT=0 means we only see frames received by the
// peer, which are frames the primary sent out (host-originated traffic).
// Our own NDRV writes go out of the peer and are not echoed back.
static int configure_bpf(int bpf_fd, const char *ifname) {
    int enable = 1;
    int disable = 0;
    int buflen = 131072;  // 128KB buffer

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);

    // Set buffer length (must be set before BIOCSETIF)
    if (ioctl(bpf_fd, BIOCSBLEN, &buflen) < 0) {
        return -1;
    }

    // Enable immediate mode (don't wait for buffer to fill)
    if (ioctl(bpf_fd, BIOCIMMEDIATE, &enable) < 0) {
        return -1;
    }

    // Do NOT see sent packets. NDRV writes are outbound on this interface;
    // we only want frames received from the peered primary.
    if (ioctl(bpf_fd, BIOCSSEESENT, &disable) < 0) {
        return -1;
    }

    // Attach to interface
    if (ioctl(bpf_fd, BIOCSETIF, &ifr) < 0) {
        return -1;
    }

    // Complete header (don't rewrite headers)
    if (ioctl(bpf_fd, BIOCSHDRCMPLT, &enable) < 0) {
        return -1;
    }

    // Promiscuous mode
    if (ioctl(bpf_fd, BIOCPROMISC, NULL) < 0) {
        return -1;
    }

    // Set read timeout (100ms) so reads return periodically for shutdown checks
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 100000;  // 100ms
    if (ioctl(bpf_fd, BIOCSRTIMEOUT, &tv) < 0) {
        return -1;
    }

    return 0;
}

// Set interface flags (up/down)
static int set_if_flags(int sockfd, const char *name, int up) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);

    if (ioctl(sockfd, SIOCGIFFLAGS, &ifr) < 0) {
        return -1;
    }

    if (up) {
        ifr.ifr_flags |= IFF_UP;
    } else {
        ifr.ifr_flags &= ~IFF_UP;
    }

    return ioctl(sockfd, SIOCSIFFLAGS, &ifr);
}

// Set interface MTU
static int set_if_mtu(int sockfd, const char *name, int mtu) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
    ifr.ifr_mtu = mtu;

    return ioctl(sockfd, SIOCSIFMTU, &ifr);
}

// Set link-layer address (MAC)
static int set_ll_addr(int sockfd, const char *name, const unsigned char *addr) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);

    // sockaddr_dl structure embedded in ifr_addr
    ifr.ifr_addr.sa_len = 6;
    ifr.ifr_addr.sa_family = AF_LINK;
    memcpy(ifr.ifr_addr.sa_data, addr, 6);

    return ioctl(sockfd, SIOCSIFLLADDR, &ifr);
}
*/
import "C"

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	ifNameSize = C.IFNAMSIZ
)

func newFeth(name, peerName string) (*Interface, error) {
	C.set_feth_legacy_mode()

	// Default names if not specified
	if name == "" {
		name = "feth"
	}
	if peerName == "" {
		peerName = "feth"
	}

	// Create management socket (AF_INET, SOCK_DGRAM - like ifconfig)
	mgmtFD := int(C.create_mgmt_socket())
	if mgmtFD < 0 {
		return nil, fmt.Errorf("failed to create management socket: %w", syscall.Errno(C.get_errno()))
	}
	defer syscall.Close(mgmtFD)

	// Following ZeroTier's proven creation order: peer first, then primary.
	// usleep between kernel operations ensures interface state settles.

	// Create peer (I/O) interface first
	cPeerName := C.CString(peerName)
	defer C.free(unsafe.Pointer(cPeerName))

	if C.create_feth(C.int(mgmtFD), cPeerName) < 0 {
		return nil, fmt.Errorf("failed to create peer feth interface: %w", syscall.Errno(C.get_errno()))
	}
	peerName = C.GoString(cPeerName)
	C.usleep(10)

	// Create primary (host-visible) interface second
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))

	if C.create_feth(C.int(mgmtFD), cName) < 0 {
		C.destroy_feth(C.int(mgmtFD), cPeerName)
		return nil, fmt.Errorf("failed to create primary feth interface: %w", syscall.Errno(C.get_errno()))
	}
	name = C.GoString(cName)
	C.usleep(10)

	// Peer them: the peer issues the peering command referencing the primary.
	if C.peer_feth(C.int(mgmtFD), cPeerName, cName) < 0 {
		C.destroy_feth(C.int(mgmtFD), cName)
		C.destroy_feth(C.int(mgmtFD), cPeerName)
		return nil, fmt.Errorf("failed to peer feth interfaces: %w", syscall.Errno(C.get_errno()))
	}
	C.usleep(10)

	// Create NDRV socket bound to the peer (for injecting frames that
	// cross the peering link to the primary).
	ndrvFD := int(C.create_ndrv_socket())
	if ndrvFD < 0 {
		C.destroy_feth(C.int(mgmtFD), cName)
		C.destroy_feth(C.int(mgmtFD), cPeerName)
		return nil, fmt.Errorf("failed to create NDRV socket: %w", syscall.Errno(C.get_errno()))
	}

	if C.bind_ndrv(C.int(ndrvFD), cPeerName) < 0 {
		syscall.Close(ndrvFD)
		C.destroy_feth(C.int(mgmtFD), cName)
		C.destroy_feth(C.int(mgmtFD), cPeerName)
		return nil, fmt.Errorf("failed to bind NDRV socket: %w", syscall.Errno(C.get_errno()))
	}

	// Open BPF on the peer interface. With BIOCSSEESENT=0, BPF only sees
	// frames received by the peer (i.e., host-originated traffic from the
	// primary crossing the peering link). Our NDRV writes, which are
	// outbound on the peer, are not echoed back.
	bpfFD := int(C.open_bpf())
	if bpfFD < 0 {
		syscall.Close(ndrvFD)
		C.destroy_feth(C.int(mgmtFD), cName)
		C.destroy_feth(C.int(mgmtFD), cPeerName)
		return nil, fmt.Errorf("failed to open BPF device: %w", syscall.Errno(C.get_errno()))
	}

	if C.configure_bpf(C.int(bpfFD), cPeerName) < 0 {
		syscall.Close(bpfFD)
		syscall.Close(ndrvFD)
		C.destroy_feth(C.int(mgmtFD), cName)
		C.destroy_feth(C.int(mgmtFD), cPeerName)
		return nil, fmt.Errorf("failed to configure BPF: %w", syscall.Errno(C.get_errno()))
	}

	return &Interface{
		name:     name,
		peerName: peerName,
		ndrvFD:   ndrvFD,
		bpfFD:    bpfFD,
		readBuf:  make([]byte, bpfReadBufSize),
	}, nil
}

func (i *Interface) send(buf []byte) (int, error) {
	n, err := syscall.Write(i.ndrvFD, buf)
	if err != nil {
		return 0, err
	}
	return n, nil
}

// BPF header layout (macOS uses 32-bit timeval in BPF, even on 64-bit):
//
//	struct bpf_hdr {
//	    struct timeval32 bh_tstamp;  // 8 bytes
//	    bpf_u_int32     bh_caplen;  // 4 bytes - captured length
//	    bpf_u_int32     bh_datalen; // 4 bytes - original length
//	    u_short         bh_hdrlen;  // 2 bytes - header length (includes padding)
//	};
const (
	bpfCaplenOff   = 8  // offset of bh_caplen
	bpfHdrlenOff   = 16 // offset of bh_hdrlen
	bpfMinHdrSize  = 18
	bpfReadBufSize = 131072
	bpfWordAlign   = 4 // BPF_ALIGNMENT on macOS
)

func bpfAlign(n int) int {
	return (n + bpfWordAlign - 1) &^ (bpfWordAlign - 1)
}

func (i *Interface) recv(buf []byte) (int, error) {
	// If we have queued packets from a previous BPF read, return the next one.
	if len(i.pktQueue) > 0 {
		pkt := i.pktQueue[0]
		i.pktQueue = i.pktQueue[1:]
		n := copy(buf, pkt)
		return n, nil
	}

	// Read from BPF - may contain multiple concatenated frames.
	n, err := syscall.Read(i.bpfFD, i.readBuf)
	if err != nil {
		if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK || err == syscall.EINTR {
			return 0, nil
		}
		return 0, err
	}

	if n < bpfMinHdrSize {
		return 0, nil
	}

	// Parse all packets in the BPF buffer.
	offset := 0
	for offset+bpfMinHdrSize <= n {
		hdrLen := int(i.readBuf[offset+bpfHdrlenOff]) | int(i.readBuf[offset+bpfHdrlenOff+1])<<8
		capLen := int(i.readBuf[offset+bpfCaplenOff]) | int(i.readBuf[offset+bpfCaplenOff+1])<<8 |
			int(i.readBuf[offset+bpfCaplenOff+2])<<16 | int(i.readBuf[offset+bpfCaplenOff+3])<<24

		if hdrLen == 0 || offset+hdrLen+capLen > n {
			break
		}

		pkt := make([]byte, capLen)
		copy(pkt, i.readBuf[offset+hdrLen:offset+hdrLen+capLen])
		i.pktQueue = append(i.pktQueue, pkt)

		offset += bpfAlign(hdrLen + capLen)
	}

	if len(i.pktQueue) == 0 {
		return 0, nil
	}

	// Return the first queued packet.
	pkt := i.pktQueue[0]
	i.pktQueue = i.pktQueue[1:]
	nc := copy(buf, pkt)
	return nc, nil
}

func (i *Interface) setState(up bool) error {
	mgmtFD := int(C.create_mgmt_socket())
	if mgmtFD < 0 {
		return fmt.Errorf("failed to create mgmt socket: %w", syscall.Errno(C.get_errno()))
	}
	defer syscall.Close(mgmtFD)

	upInt := 0
	if up {
		upInt = 1
	}

	cName := C.CString(i.name)
	defer C.free(unsafe.Pointer(cName))
	if C.set_if_flags(C.int(mgmtFD), cName, C.int(upInt)) < 0 {
		return fmt.Errorf("failed to set primary interface state: %w", syscall.Errno(C.get_errno()))
	}

	cPeerName := C.CString(i.peerName)
	defer C.free(unsafe.Pointer(cPeerName))
	if C.set_if_flags(C.int(mgmtFD), cPeerName, C.int(upInt)) < 0 {
		return fmt.Errorf("failed to set peer interface state: %w", syscall.Errno(C.get_errno()))
	}

	return nil
}

func (i *Interface) setMTU(mtu int) error {
	mgmtFD := int(C.create_mgmt_socket())
	if mgmtFD < 0 {
		return fmt.Errorf("failed to create mgmt socket: %w", syscall.Errno(C.get_errno()))
	}
	defer syscall.Close(mgmtFD)

	cName := C.CString(i.name)
	defer C.free(unsafe.Pointer(cName))

	if C.set_if_mtu(C.int(mgmtFD), cName, C.int(mtu)) < 0 {
		return fmt.Errorf("failed to set MTU: %w", syscall.Errno(C.get_errno()))
	}
	return nil
}

func (i *Interface) setLLAddr(addr net.HardwareAddr) error {
	mgmtFD := int(C.create_mgmt_socket())
	if mgmtFD < 0 {
		return fmt.Errorf("failed to create mgmt socket: %w", syscall.Errno(C.get_errno()))
	}
	defer syscall.Close(mgmtFD)

	cName := C.CString(i.name)
	defer C.free(unsafe.Pointer(cName))

	if C.set_ll_addr(C.int(mgmtFD), cName, (*C.uchar)(unsafe.Pointer(&addr[0]))) < 0 {
		return fmt.Errorf("failed to set MAC address: %w", syscall.Errno(C.get_errno()))
	}
	return nil
}

func (i *Interface) setNonBlocking(nonblocking bool) error {
	flags, err := unix.FcntlInt(uintptr(i.bpfFD), unix.F_GETFL, 0)
	if err != nil {
		return err
	}

	if nonblocking {
		flags |= unix.O_NONBLOCK
	} else {
		flags &^= unix.O_NONBLOCK
	}

	_, err = unix.FcntlInt(uintptr(i.bpfFD), unix.F_SETFL, flags)
	return err
}

func (i *Interface) destroy() error {
	var errs []error

	// Set non-blocking to interrupt any pending Read
	i.setNonBlocking(true)

	// Close BPF
	if err := syscall.Close(i.bpfFD); err != nil {
		errs = append(errs, fmt.Errorf("close BPF: %w", err))
	}

	// Close NDRV socket
	if err := syscall.Close(i.ndrvFD); err != nil {
		errs = append(errs, fmt.Errorf("close NDRV: %w", err))
	}

	// Create management socket for cleanup
	mgmtFD := int(C.create_mgmt_socket())
	if mgmtFD < 0 {
		errs = append(errs, fmt.Errorf("create mgmt socket: %w", syscall.Errno(C.get_errno())))
		return errors.Join(errs...)
	}
	defer syscall.Close(mgmtFD)

	// Destroy peer interface
	cPeerName := C.CString(i.peerName)
	defer C.free(unsafe.Pointer(cPeerName))
	if C.destroy_feth(C.int(mgmtFD), cPeerName) < 0 {
		errs = append(errs, fmt.Errorf("destroy peer: %w", syscall.Errno(C.get_errno())))
	}

	// Destroy primary interface
	cName := C.CString(i.name)
	defer C.free(unsafe.Pointer(cName))
	if C.destroy_feth(C.int(mgmtFD), cName) < 0 {
		errs = append(errs, fmt.Errorf("destroy primary: %w", syscall.Errno(C.get_errno())))
	}

	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}
