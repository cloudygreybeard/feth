
                                     FETH
                                     ════

                       Fake Ethernet Interfaces for macOS
                                 A Go Library


OVERVIEW

    This library provides TAP-like virtual Ethernet interfaces on macOS
    using the undocumented feth (fake Ethernet) interface built into the
    operating system.

    Unlike conventional TAP devices which require kernel extensions on
    macOS, feth interfaces can be created with root privileges without
    any additional drivers, kernel extensions, or Apple entitlements.


REQUIREMENTS

    - macOS 10.13 (High Sierra) or later
      Tested on macOS 15.6 and macOS 26
    - Root privileges (sudo)
    - CGO enabled
    - Go 1.25+


INSTALLATION

    go get github.com/cloudygreybeard/feth


USAGE

    package main

    import (
        "log"
        "github.com/cloudygreybeard/feth"
    )

    func main() {
        // Create interface pair
        iface, err := feth.New()
        if err != nil {
            log.Fatal(err)
        }
        defer iface.Close()

        // Bring interface up (sets both primary and peer UP)
        iface.Up()

        // Read/write Ethernet frames
        buf := make([]byte, 1522)
        n, _ := iface.Read(buf)
        iface.Write(buf[:n])
    }


HOW IT WORKS

    The feth interface creates a pair of virtual Ethernet devices that
    are "peered" together internally by the macOS kernel (XNU if_fake):

        +------------------+          +------------------+
        |    primary       |<-------->|      peer        |
        | (host-visible)   |  peered  |   (I/O device)   |
        +------------------+          +------------------+
                ^                              ^
                |                              |
          Exposed to host               NDRV + BPF
           network stack              (packet injection
                                       and capture)

    Both NDRV (for injection) and BPF (for capture) are bound to the
    peer interface. This is the established pattern for feth-based
    virtual networking on macOS, derived from XNU kernel source analysis.

    Data flow:

        Write(frame)
          -> NDRV sends frame out of peer
          -> Kernel delivers it to primary via peering link
          -> Host network stack processes it

        Host sends packet via primary
          -> Frame goes out of primary
          -> Kernel delivers it to peer via peering link
          -> BPF on peer captures it (BIOCSSEESENT=0)
          -> Read(buf) returns the frame

    Because BIOCSSEESENT=0 is set on the peer's BPF, only frames
    received by the peer (host-originated traffic from the primary)
    are captured. Frames injected via NDRV (which are outbound on
    the peer) are not echoed back through Read().

    This approach requires no kernel extension loading, no SIP
    modifications, and no Apple Developer entitlements.


EXAMPLES

    cmd/feth-test     Create an interface pair, print metadata, wait.
    cmd/feth-ping     ARP/ICMP echo responder on a virtual IP.

    Running feth-ping:

        sudo go run ./cmd/feth-ping
        # In another terminal:
        ping 10.77.0.2


KNOWN ISSUES

    macOS Local Network Permission

    On macOS Ventura and later, applications require the "Local Network"
    privacy permission to access local interfaces. If processes spawned
    from an IDE or application (e.g. Cursor, VS Code) experience
    "sendto: No route to host" errors when the interface and routes are
    correctly configured, check:

        System Settings -> Privacy & Security -> Local Network

    Ensure the parent application has this permission enabled.


LIMITATIONS

    - macOS only (Linux has native TAP support; use that instead)
    - Requires root privileges to create interfaces
    - Interface names are always "fethN" (assigned by kernel)
    - Not officially documented by Apple; may change in future macOS
    - Maximum MTU appears to be 2048 bytes (kernel-imposed)


TESTING

    Integration tests require root privileges:

        sudo go test -tags integration -v ./...


REFERENCES

    - XNU kernel source: bsd/net/if_fake.c, bsd/net/ndrv.c
    - tappers (Rust): https://github.com/pkts-rs/tappers
    - https://apple.stackexchange.com/questions/337715


LICENSE

    Apache License 2.0

    See LICENSE file for full terms.
