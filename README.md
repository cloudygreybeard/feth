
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
    - Root privileges (sudo)
    - CGO enabled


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

        // Bring interface up
        iface.Up()

        // Read/write Ethernet frames
        buf := make([]byte, 1522)
        n, _ := iface.Read(buf)
        iface.Write(buf[:n])
    }


HOW IT WORKS

    The feth interface creates a pair of virtual Ethernet devices that
    are "peered" together internally by the macOS kernel:

        +------------------+          +------------------+
        |     feth0        |<-------->|     feth1        |
        |   (primary)      |  peered  |     (peer)       |
        +------------------+          +------------------+
                ^                              ^
                |                              |
          Exposed to host                  Packet I/O
           network stack                  (NDRV + BPF)

    Packets sent to the primary interface appear on the peer, and vice
    versa. The library uses:

    - NDRV socket: For sending raw Ethernet frames
    - BPF device:  For receiving frames in promiscuous mode

    This approach requires no kernel extension loading, no SIP
    modifications, and no Apple Developer entitlements.


LIMITATIONS

    - macOS only (Linux has native TAP support; use that instead)
    - Requires root privileges to create interfaces
    - Interface names are always "fethN" (cannot be customized)
    - Not officially documented by Apple; may change in future macOS
    - BPF reads may return multiple packets; currently only the first
      packet per read is processed (sufficient for low-traffic use)


REFERENCES

    - XNU kernel source: bsd/net/if_fake.c
    - tappers (Rust): https://github.com/pkts-rs/tappers


LICENSE

    Apache License 2.0

    See LICENSE file for full terms.
