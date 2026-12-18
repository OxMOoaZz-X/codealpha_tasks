#!/usr/bin/env python3
"""Build sample_traffic.pcap - a synthetic capture used to demo and test sniffer.py.

Nothing here came from a real network. The addresses are RFC 5737 / RFC 1918
documentation ranges and every payload is a made-up string, so the file is safe
to commit and safe to hand to anyone.

Run:  python3 sample/make_sample_pcap.py
Out:  sample/sample_traffic.pcap
"""

import os
import struct

ETH_IPV4 = 0x0800
ETH_ARP = 0x0806
ETH_IPV6 = 0x86DD


def checksum16(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def mac(text):
    return bytes(int(part, 16) for part in text.split(":"))


def ip_bytes(text):
    return bytes(int(part) for part in text.split("."))


def ethernet(dst, src, ethertype, payload):
    return mac(dst) + mac(src) + struct.pack("!H", ethertype) + payload


def ipv4(src, dst, protocol, payload, corrupt_checksum=False):
    total_length = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,            # version 4, header length 5 words (20 bytes)
        0,               # DSCP / ECN
        total_length,
        0x1234,          # identification
        0x4000,          # flags: don't fragment
        64,              # TTL
        protocol,
        0,               # checksum placeholder
        ip_bytes(src),
        ip_bytes(dst),
    )
    value = checksum16(header)
    if corrupt_checksum:
        value ^= 0xFFFF
    header = header[:10] + struct.pack("!H", value) + header[12:]
    return header + payload


def tcp(src_port, dst_port, flags, seq=1, ack=0, payload=b""):
    offset_flags = (5 << 12) | flags
    header = struct.pack("!HHIIHHHH", src_port, dst_port, seq, ack, offset_flags, 8192, 0, 0)
    return header + payload


def udp(src_port, dst_port, payload):
    return struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload


SYN, ACK, PSH = 0x02, 0x10, 0x08


def build_packets():
    """Return a list of (timestamp, frame)."""
    packets = []
    t = 1_700_000_000.0
    client, server = "192.168.1.50", "93.184.216.34"
    scanner, target = "192.168.1.66", "192.168.1.10"

    def add(frame, step=0.001):
        nonlocal t
        packets.append((t, frame))
        t += step

    # ARP request - proves non-IP frames are counted, not dropped silently.
    arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1,
                      mac("00:00:00:00:00:00"), ip_bytes("192.168.1.1"),
                      mac("aa:bb:cc:00:11:22"), ip_bytes("192.168.1.50"))
    add(ethernet("ff:ff:ff:ff:ff:ff", "aa:bb:cc:00:11:22", ETH_ARP, arp))

    # DNS query over UDP/53 - flagged as a cleartext protocol.
    add(ethernet("00:11:22:33:44:55", "aa:bb:cc:00:11:22", ETH_IPV4,
                 ipv4(client, "8.8.8.8", 17,
                      udp(51000, 53, b"synthetic-dns-query"))))

    # TCP handshake + HTTP GET over port 80 - cleartext.
    add(ethernet("00:11:22:33:44:55", "aa:bb:cc:00:11:22", ETH_IPV4,
                 ipv4(client, server, 6, tcp(51001, 80, SYN))))
    add(ethernet("aa:bb:cc:00:11:22", "00:11:22:33:44:55", ETH_IPV4,
                 ipv4(server, client, 6, tcp(80, 51001, SYN | ACK, ack=2))))
    add(ethernet("00:11:22:33:44:55", "aa:bb:cc:00:11:22", ETH_IPV4,
                 ipv4(client, server, 6,
                      tcp(51001, 80, PSH | ACK, seq=2, ack=2,
                          payload=b"GET /synthetic-example HTTP/1.1"))))

    # HTTPS on 443 - encrypted, should not raise a cleartext finding.
    for _ in range(3):
        add(ethernet("00:11:22:33:44:55", "aa:bb:cc:00:11:22", ETH_IPV4,
                     ipv4(client, server, 6,
                          tcp(51002, 443, PSH | ACK, payload=b"\x16\x03\x01fake"))))

    # ICMP echo request.
    add(ethernet("00:11:22:33:44:55", "aa:bb:cc:00:11:22", ETH_IPV4,
                 ipv4(client, "8.8.8.8", 1, struct.pack("!BBH", 8, 0, 0) + b"synthetic")))

    # IPv6 frame - counted as its own kind.
    add(ethernet("33:33:00:00:00:01", "aa:bb:cc:00:11:22", ETH_IPV6, b"\x60" + b"\x00" * 39))

    # Port scan: 12 bare SYNs from one host to 12 different ports.
    for port in range(20, 32):
        add(ethernet("00:11:22:33:44:55", "aa:bb:cc:00:11:22", ETH_IPV4,
                     ipv4(scanner, target, 6, tcp(40000 + port, port, SYN))), 0.002)

    # One frame with a deliberately broken IPv4 checksum, to show that the
    # analyser notices corruption instead of trusting every packet.
    add(ethernet("00:11:22:33:44:55", "aa:bb:cc:00:11:22", ETH_IPV4,
                 ipv4("10.0.0.9", client, 17, udp(53, 51003, b"reply"),
                      corrupt_checksum=True)))

    return packets


def write_pcap(path, packets):
    with open(path, "wb") as fh:
        # magic, version 2.4, thiszone 0, sigfigs 0, snaplen 65535, linktype 1
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, frame in packets:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            fh.write(frame)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out = os.path.join(here, "sample_traffic.pcap")
    packets = build_packets()
    write_pcap(out, packets)
    print("wrote %s (%d packets)" % (out, len(packets)))


if __name__ == "__main__":
    main()
