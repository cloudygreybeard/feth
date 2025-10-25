//go:build darwin

package feth

/*
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/types.h>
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

// Bind NDRV socket to interface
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

// Configure BPF device for feth use
static int configure_bpf(int bpf_fd, const char *ifname) {
    int enable = 1;
    int disable = 0;
    int buflen = 131072;  // 128KB buffer

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);

    // Set buffer length
    if (ioctl(bpf_fd, BIOCSBLEN, &buflen) < 0) {
        return -1;
    }

    // Enable immediate mode (don't wait for buffer to fill)
    if (ioctl(bpf_fd, BIOCIMMEDIATE, &enable) < 0) {
        return -1;
    }

    // Don't see our own sent packets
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

	// Create primary feth interface
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))

	if C.create_feth(C.int(mgmtFD), cName) < 0 {
		return nil, fmt.Errorf("failed to create primary feth interface: %w", syscall.Errno(C.get_errno()))
	}
	name = C.GoString(cName)

	// Create peer feth interface
	cPeerName := C.CString(peerName)
	defer C.free(unsafe.Pointer(cPeerName))

	if C.create_feth(C.int(mgmtFD), cPeerName) < 0 {
		C.destroy_feth(C.int(mgmtFD), cName)
		return nil, fmt.Errorf("failed to create peer feth interface: %w", syscall.Errno(C.get_errno()))
	}
	peerName = C.GoString(cPeerName)

	// Peer the interfaces together
	if C.peer_feth(C.int(mgmtFD), cName, cPeerName) < 0 {
		C.destroy_feth(C.int(mgmtFD), cPeerName)
		C.destroy_feth(C.int(mgmtFD), cName)
		return nil, fmt.Errorf("failed to peer feth interfaces: %w", syscall.Errno(C.get_errno()))
	}

	// Create NDRV socket for packet I/O
	ndrvFD := int(C.create_ndrv_socket())
	if ndrvFD < 0 {
		C.destroy_feth(C.int(mgmtFD), cPeerName)
		C.destroy_feth(C.int(mgmtFD), cName)
		return nil, fmt.Errorf("failed to create NDRV socket: %w", syscall.Errno(C.get_errno()))
	}

	// Bind NDRV socket to peer interface (for sending)
	if C.bind_ndrv(C.int(ndrvFD), cPeerName) < 0 {
		syscall.Close(ndrvFD)
		C.destroy_feth(C.int(mgmtFD), cPeerName)
		C.destroy_feth(C.int(mgmtFD), cName)
		return nil, fmt.Errorf("failed to bind NDRV socket: %w", syscall.Errno(C.get_errno()))
	}

	// Open BPF device (for receiving)
	bpfFD := int(C.open_bpf())
	if bpfFD < 0 {
		syscall.Close(ndrvFD)
		C.destroy_feth(C.int(mgmtFD), cPeerName)
		C.destroy_feth(C.int(mgmtFD), cName)
		return nil, fmt.Errorf("failed to open BPF device: %w", syscall.Errno(C.get_errno()))
	}

	// Configure BPF for peer interface
	if C.configure_bpf(C.int(bpfFD), cPeerName) < 0 {
		syscall.Close(bpfFD)
		syscall.Close(ndrvFD)
		C.destroy_feth(C.int(mgmtFD), cPeerName)
		C.destroy_feth(C.int(mgmtFD), cName)
		return nil, fmt.Errorf("failed to configure BPF: %w", syscall.Errno(C.get_errno()))
	}

	return &Interface{
		name:     name,
		peerName: peerName,
		ndrvFD:   ndrvFD,
		bpfFD:    bpfFD,
	}, nil
}

func (i *Interface) send(buf []byte) (int, error) {
	n, err := syscall.Write(i.ndrvFD, buf)
	if err != nil {
		return 0, err
	}
	return n, nil
}

// BPF header offsets (macOS 64-bit)
// Note: BPF can return multiple packets per read; currently only the first
// packet is processed. This is sufficient for low-traffic scenarios.
//
//	struct bpf_hdr {
//	    struct timeval bh_tstamp;  // 16 bytes on 64-bit
//	    u_int          bh_caplen;  // 4 bytes - captured length
//	    u_int          bh_datalen; // 4 bytes - original length
//	    u_short        bh_hdrlen;  // 2 bytes - header length (includes padding)
//	};
const (
	bpfTstampSize  = 16
	bpfCaplenOff   = bpfTstampSize
	bpfDatalenOff  = bpfTstampSize + 4
	bpfHdrlenOff   = bpfTstampSize + 8
	bpfMinHdrSize  = bpfTstampSize + 10
	bpfReadBufSize = 131072 // Match BPF buffer size
)

func (i *Interface) recv(buf []byte) (int, error) {
	// Read from BPF - may contain multiple packets with headers
	readBuf := make([]byte, bpfReadBufSize)
	n, err := syscall.Read(i.bpfFD, readBuf)
	if err != nil {
		return 0, err
	}
	if n < bpfMinHdrSize {
		return 0, nil // No complete packet
	}

	// Parse BPF header to find packet data
	// bh_hdrlen is at offset 26 (16 + 4 + 4 + 2 for alignment)
	// Actually, we need to read bh_hdrlen to know where data starts
	hdrLen := int(readBuf[bpfHdrlenOff]) | int(readBuf[bpfHdrlenOff+1])<<8
	capLen := int(readBuf[bpfCaplenOff]) | int(readBuf[bpfCaplenOff+1])<<8 |
		int(readBuf[bpfCaplenOff+2])<<16 | int(readBuf[bpfCaplenOff+3])<<24

	if hdrLen > n || hdrLen+capLen > n {
		return 0, nil // Incomplete packet
	}

	// Copy packet data (skip BPF header)
	if capLen > len(buf) {
		capLen = len(buf)
	}
	copy(buf, readBuf[hdrLen:hdrLen+capLen])

	return capLen, nil
}

func (i *Interface) setState(up bool) error {
	mgmtFD := int(C.create_mgmt_socket())
	if mgmtFD < 0 {
		return fmt.Errorf("failed to create mgmt socket: %w", syscall.Errno(C.get_errno()))
	}
	defer syscall.Close(mgmtFD)

	cName := C.CString(i.name)
	defer C.free(unsafe.Pointer(cName))

	upInt := 0
	if up {
		upInt = 1
	}

	if C.set_if_flags(C.int(mgmtFD), cName, C.int(upInt)) < 0 {
		return fmt.Errorf("failed to set interface state: %w", syscall.Errno(C.get_errno()))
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
