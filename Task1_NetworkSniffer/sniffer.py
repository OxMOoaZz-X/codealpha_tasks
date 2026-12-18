#!/usr/bin/env python3
"""sniffer.py - a small, read-only packet analyser.

Purpose: look at what is actually on the wire and describe it, so you can spot
things that should not be there (cleartext protocols, scan-like traffic,
unexpected talkers).

Safety rules this tool follows on purpose:
  * Payloads stay hidden unless you ask. --payload shows a short printable
    preview (48 bytes) per packet, enough to see why cleartext protocols are a
    problem, not enough to turn the tool into a credential collector.
  * It never forwards, edits or replays packets. It only reads.
  * File mode needs no third-party libraries. Live capture on Windows/macOS
    uses Scapy (with Npcap on Windows); on Linux it uses a raw socket.

Modes:
  python3 sniffer.py --read sample/sample_traffic.pcap
  python  sniffer.py --live --limit 100 -v --payload   # Windows, admin + Npcap
  sudo python3 sniffer.py --live eth0 --limit 500      # Linux, raw socket

Author: Moaz Alaa - CodeAlpha Cyber Security internship, Task 1.
"""

from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
from collections import Counter, defaultdict

# ---------------------------------------------------------------------------
# Protocol numbers and names
# ---------------------------------------------------------------------------

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_IPV6 = 0x86DD

PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}

TCP_FLAG_NAMES = [
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
]

# Ports whose traffic is readable by anyone on the path. Presence of these is
# worth flagging in a review, not blocking on its own.
CLEARTEXT_PORTS = {
    21: "FTP",
    23: "Telnet",
    25: "SMTP",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    161: "SNMP",
}

# A source that opens this many different ports with bare SYNs looks like a
# port scan rather than a normal client.
SCAN_PORT_THRESHOLD = 10


# ---------------------------------------------------------------------------
# pcap reading (classic libpcap format, the one Wireshark and tcpdump write)
# ---------------------------------------------------------------------------

def read_pcap(path):
    """Yield (timestamp_float, frame_bytes) for every packet in a .pcap file.

    The 24-byte global header tells us the byte order and link type. Each
    record then has a 16-byte header (seconds, microseconds, captured length,
    original length) followed by the frame itself.
    """
    with open(path, "rb") as fh:
        global_header = fh.read(24)
        if len(global_header) < 24:
            raise ValueError("file is too short to be a pcap")

        magic = global_header[:4]
        if magic == b"\xd4\xc3\xb2\xa1":
            endian = "<"
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian = ">"
        else:
            raise ValueError(
                "not a classic pcap file (magic %r). pcapng is not supported."
                % magic
            )

        link_type = struct.unpack(endian + "I", global_header[20:24])[0]
        if link_type != 1:
            raise ValueError("expected Ethernet (link type 1), got %d" % link_type)

        while True:
            record_header = fh.read(16)
            if len(record_header) < 16:
                return  # clean end of file
            ts_sec, ts_usec, incl_len, _orig_len = struct.unpack(
                endian + "IIII", record_header
            )
            frame = fh.read(incl_len)
            if len(frame) < incl_len:
                return  # truncated last record, stop quietly
            yield ts_sec + ts_usec / 1_000_000.0, frame


# ---------------------------------------------------------------------------
# Header parsing. Each parser takes bytes and returns a dict, or None if the
# frame is too short / not the protocol we expected.
# ---------------------------------------------------------------------------

def parse_ethernet(frame):
    if len(frame) < 14:
        return None
    dst, src, ethertype = struct.unpack("!6s6sH", frame[:14])
    return {
        "dst": format_mac(dst),
        "src": format_mac(src),
        "ethertype": ethertype,
        "payload": frame[14:],
    }


def format_mac(raw):
    return ":".join("%02x" % b for b in raw)


def parse_ipv4(data):
    if len(data) < 20:
        return None
    version_ihl = data[0]
    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4
    if version != 4 or ihl < 20 or len(data) < ihl:
        return None

    total_length, _ident, _flags_frag, _ttl, protocol = struct.unpack(
        "!HHHBB", data[2:10]
    )
    src = socket.inet_ntoa(data[12:16])
    dst = socket.inet_ntoa(data[16:20])
    header_checksum = struct.unpack("!H", data[10:12])[0]

    return {
        "ihl": ihl,
        "total_length": total_length,
        "protocol": protocol,
        "src": src,
        "dst": dst,
        "header_checksum": header_checksum,
        "checksum_ok": checksum16(data[:ihl]) == 0,
        "payload": data[ihl:total_length] if total_length >= ihl else data[ihl:],
    }


def checksum16(data):
    """Internet checksum. A correct header checksums to 0 when you add it up."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def parse_tcp(data):
    if len(data) < 20:
        return None
    src_port, dst_port, seq, ack = struct.unpack("!HHII", data[:12])
    offset_flags = struct.unpack("!H", data[12:14])[0]
    data_offset = (offset_flags >> 12) * 4
    flags = offset_flags & 0x01FF
    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "seq": seq,
        "ack": ack,
        "flags": flags,
        "flag_names": flags_to_names(flags),
        "payload_len": max(0, len(data) - data_offset),
        "payload": bytes(data[data_offset:]),
    }


def carries_traffic(protocol, l4):
    """True when this packet is part of a real exchange, not a bare probe.

    TCP: payload present, or the ACK flag set (handshake answered).
    UDP: payload present.
    """
    if protocol == 6:
        return l4["payload_len"] > 0 or bool(l4["flags"] & 0x10)
    return l4["payload_len"] > 0


def flags_to_names(flags):
    return [name for bit, name in TCP_FLAG_NAMES if flags & bit]


def parse_udp(data):
    if len(data) < 8:
        return None
    src_port, dst_port, length, _checksum = struct.unpack("!HHHH", data[:8])
    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "length": length,
        "payload_len": max(0, length - 8),
        "payload": bytes(data[8:length]) if length >= 8 else b"",
    }


def parse_icmp(data):
    if len(data) < 4:
        return None
    icmp_type, code = data[0], data[1]
    return {"type": icmp_type, "code": code}


def parse_frame(frame):
    """Turn one raw Ethernet frame into a flat dict of what we found."""
    eth = parse_ethernet(frame)
    if eth is None:
        return {"kind": "truncated"}

    if eth["ethertype"] == ETHERTYPE_ARP:
        return {"kind": "ARP", "eth": eth}
    if eth["ethertype"] == ETHERTYPE_IPV6:
        return {"kind": "IPv6", "eth": eth}
    if eth["ethertype"] != ETHERTYPE_IPV4:
        return {"kind": "other-ethertype", "eth": eth}

    ip = parse_ipv4(eth["payload"])
    if ip is None:
        return {"kind": "bad-ipv4", "eth": eth}

    packet = {"kind": "IPv4", "eth": eth, "ip": ip, "l4": None}
    if ip["protocol"] == 6:
        packet["l4"] = parse_tcp(ip["payload"])
    elif ip["protocol"] == 17:
        packet["l4"] = parse_udp(ip["payload"])
    elif ip["protocol"] == 1:
        packet["l4"] = parse_icmp(ip["payload"])
    return packet


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

class Analyzer:
    """Collects counters as packets stream past, then reports on them."""

    def __init__(self, local_ips=None):
        # Addresses of this machine. Outgoing packets from them are often
        # captured before the network card fills in the checksum
        # (checksum offloading), so they are not counted as corruption.
        self.local_ips = set(local_ips or ())
        self.offloaded_checksums = 0
        self.packet_count = 0
        self.byte_count = 0
        self.protocols = Counter()
        self.kinds = Counter()
        self.src_ips = Counter()
        self.dst_ips = Counter()
        self.dst_ports = Counter()
        self.cleartext_hits = Counter()
        self.checksum_errors = 0
        self.syn_targets = defaultdict(set)   # src_ip -> set of dst ports
        self.syn_packets = Counter()          # src_ip -> bare SYN count
        self.first_ts = None
        self.last_ts = None

    def add(self, ts, frame):
        self.packet_count += 1
        self.byte_count += len(frame)
        if self.first_ts is None or ts < self.first_ts:
            self.first_ts = ts
        if self.last_ts is None or ts > self.last_ts:
            self.last_ts = ts

        packet = parse_frame(frame)
        self.kinds[packet["kind"]] += 1
        if packet["kind"] != "IPv4":
            return packet

        ip = packet["ip"]
        self.protocols[PROTO_NAMES.get(ip["protocol"], "proto-%d" % ip["protocol"])] += 1
        self.src_ips[ip["src"]] += 1
        self.dst_ips[ip["dst"]] += 1
        if not ip["checksum_ok"]:
            if ip["src"] in self.local_ips:
                self.offloaded_checksums += 1
            else:
                self.checksum_errors += 1

        l4 = packet["l4"]
        if l4 is None:
            return packet

        if ip["protocol"] in (6, 17):
            self.dst_ports[l4["dst_port"]] += 1
            # Only count real conversations, not bare probes. A scan sends SYNs
            # to ports 21/23/25 without ever opening them, and that is a scan
            # finding, not evidence that FTP or Telnet traffic exists.
            if carries_traffic(ip["protocol"], l4):
                for port in (l4["src_port"], l4["dst_port"]):
                    if port in CLEARTEXT_PORTS:
                        self.cleartext_hits[CLEARTEXT_PORTS[port]] += 1

        if ip["protocol"] == 6:
            flags = l4["flags"]
            is_syn = bool(flags & 0x02)
            is_ack = bool(flags & 0x10)
            if is_syn and not is_ack:
                self.syn_packets[ip["src"]] += 1
                self.syn_targets[ip["src"]].add(l4["dst_port"])
        return packet

    def findings(self):
        """Human-readable observations, most useful first."""
        out = []

        for proto, count in self.cleartext_hits.most_common():
            out.append(
                "%d packet(s) on %s. That traffic is readable by anyone on the "
                "path; prefer the encrypted equivalent." % (count, proto)
            )

        for src, ports in self.syn_targets.items():
            if len(ports) >= SCAN_PORT_THRESHOLD:
                out.append(
                    "%s sent bare SYNs to %d different ports (%d SYN packets) - "
                    "looks like a port scan, not a normal client."
                    % (src, len(ports), self.syn_packets[src])
                )

        if self.checksum_errors:
            out.append(
                "%d packet(s) had a bad IPv4 header checksum - corruption or a "
                "hand-crafted frame." % self.checksum_errors
            )

        if self.offloaded_checksums:
            out.append(
                "%d outgoing packet(s) from this machine had no valid checksum yet - "
                "checksum offloading on the network card, not corruption."
                % self.offloaded_checksums
            )

        if not out:
            out.append("No cleartext protocols, scan patterns or checksum errors seen.")
        return out

    def summary(self):
        duration = 0.0
        if self.first_ts is not None and self.last_ts is not None:
            duration = self.last_ts - self.first_ts

        return {
            "packets": self.packet_count,
            "bytes": self.byte_count,
            "duration_seconds": round(duration, 3),
            "kinds": dict(self.kinds),
            "protocols": dict(self.protocols),
            "top_sources": self.src_ips.most_common(5),
            "top_destinations": self.dst_ips.most_common(5),
            "top_destination_ports": self.dst_ports.most_common(5),
            "cleartext_services": dict(self.cleartext_hits),
            "checksum_errors": self.checksum_errors,
            "offloaded_checksums": self.offloaded_checksums,
            "findings": self.findings(),
        }


def local_ipv4_addresses(interface=None):
    """Best-effort list of this machine's IPv4 addresses (no packets are sent)."""
    found = set()
    try:
        found.update(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError:
        pass
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("192.0.2.1", 9))   # UDP connect only picks a route
            found.add(probe.getsockname()[0])
        finally:
            probe.close()
    except OSError:
        pass
    try:
        from scapy.all import get_if_addr, conf
        found.add(get_if_addr(interface or conf.iface))
    except Exception:
        pass
    found.discard("0.0.0.0")
    return found


PAYLOAD_PREVIEW_BYTES = 48


def payload_preview(data, limit=PAYLOAD_PREVIEW_BYTES):
    """Printable ASCII preview of the first bytes; anything else becomes '.'."""
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data[:limit])


def describe_packet(ts, packet, show_payload=False):
    """One line per packet for -v. Payload preview only with show_payload."""
    if packet["kind"] != "IPv4":
        return "%.6f  %s" % (ts, packet["kind"])

    ip = packet["ip"]
    l4 = packet["l4"]
    proto = PROTO_NAMES.get(ip["protocol"], "proto-%d" % ip["protocol"])

    if ip["protocol"] == 6 and l4:
        detail = "%d -> %d [%s] len=%d" % (
            l4["src_port"],
            l4["dst_port"],
            ",".join(l4["flag_names"]) or "-",
            l4["payload_len"],
        )
    elif ip["protocol"] == 17 and l4:
        detail = "%d -> %d len=%d" % (l4["src_port"], l4["dst_port"], l4["payload_len"])
    elif ip["protocol"] == 1 and l4:
        detail = "type=%d code=%d" % (l4["type"], l4["code"])
    else:
        detail = "no L4 parsed"

    line = "%.6f  %-15s -> %-15s  %-4s  %s" % (ts, ip["src"], ip["dst"], proto, detail)
    if show_payload and l4 and l4.get("payload"):
        line += "  | " + payload_preview(l4["payload"])
    return line


# ---------------------------------------------------------------------------
# Live capture (Linux only, needs root). Same parser as the file path.
# ---------------------------------------------------------------------------

def live_frames(interface, limit):
    """Yield (timestamp, frame) from the best live source for this OS."""
    if hasattr(socket, "AF_PACKET") and interface:
        return live_frames_linux(interface, limit)
    return live_frames_scapy(interface or None, limit)


def live_frames_scapy(interface, limit):
    """Yield (timestamp, frame) using Scapy. Windows needs Npcap and an admin shell.

    Scapy hands back each packet; bytes(pkt) is the raw Ethernet frame, which
    goes through exactly the same hand-written parser as the file mode.
    """
    try:
        from scapy.all import AsyncSniffer
    except ImportError:
        raise OSError("live capture here needs Scapy: pip install scapy "
                      "(and Npcap from npcap.com on Windows)")
    import queue

    frames = queue.Queue()
    sniffer = AsyncSniffer(iface=interface, store=False,
                           prn=lambda pkt: frames.put((float(pkt.time), bytes(pkt))))
    sniffer.start()
    seen = 0
    try:
        while limit is None or seen < limit:
            try:
                item = frames.get(timeout=1.0)
            except queue.Empty:
                continue
            seen += 1
            yield item
    finally:
        if sniffer.running:
            sniffer.stop()


def live_frames_linux(interface, limit):
    """Yield (timestamp, frame) from a raw AF_PACKET socket.

    Needs CAP_NET_RAW (run with sudo). Nothing is transmitted; we only read
    the frames the kernel copies to us.
    """
    import time

    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    sock.bind((interface, 0))
    sock.settimeout(1.0)
    seen = 0
    try:
        while limit is None or seen < limit:
            try:
                frame = sock.recv(65535)
            except socket.timeout:
                continue
            seen += 1
            yield time.time(), frame
    finally:
        sock.close()


def write_pcap(path, records):
    """Write (timestamp, frame) records as a classic .pcap Wireshark can open."""
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, frame in records:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            if usec >= 1_000_000:
                sec, usec = sec + 1, usec - 1_000_000
            fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            fh.write(frame)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def print_report(analyzer, verbose=False):
    s = analyzer.summary()
    print("=" * 66)
    print("Capture summary")
    print("=" * 66)
    print("Packets        : %d" % s["packets"])
    print("Bytes          : %d" % s["bytes"])
    print("Duration (s)   : %.3f" % s["duration_seconds"])
    print("Frame types    : %s" % fmt_pairs(s["kinds"]))
    print("IP protocols   : %s" % fmt_pairs(s["protocols"]))
    print("Top sources    : %s" % fmt_pairs(s["top_sources"]))
    print("Top dests      : %s" % fmt_pairs(s["top_destinations"]))
    print("Top dest ports : %s" % fmt_pairs(s["top_destination_ports"]))
    print()
    print("Findings")
    for line in s["findings"]:
        print("  - " + line)


def fmt_pairs(pairs):
    """Format either a dict or a list of (key, value) tuples as one line."""
    if not pairs:
        return "-"
    items = pairs.items() if isinstance(pairs, dict) else pairs
    return ", ".join("%s=%s" % (k, v) for k, v in items)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Read-only packet analyser (educational, defensive)."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--read", metavar="PCAP", help="parse a .pcap file")
    source.add_argument("--live", metavar="IFACE", nargs="?", const="",
                        help="capture live; interface optional on Windows (admin + Npcap)")
    parser.add_argument("--limit", type=int, default=None, help="stop after N packets")
    parser.add_argument("-v", "--verbose", action="store_true", help="one line per packet")
    parser.add_argument("--payload", action="store_true",
                        help="with -v, show a 48-byte printable payload preview")
    parser.add_argument("--save", metavar="PCAP", help="also save the frames to a .pcap file")
    parser.add_argument("--json", action="store_true", help="print the summary as JSON")
    args = parser.parse_args(argv)

    analyzer = Analyzer(
        local_ips=local_ipv4_addresses(args.live or None) if args.live is not None else None
    )
    saved = []
    try:
        frames = (
            read_pcap(args.read)
            if args.read is not None
            else live_frames(args.live, args.limit)
        )
        for index, (ts, frame) in enumerate(frames):
            if args.limit is not None and index >= args.limit:
                break
            packet = analyzer.add(ts, frame)
            if args.save:
                saved.append((ts, frame))
            if args.verbose:
                print(describe_packet(ts, packet, args.payload))
    except KeyboardInterrupt:
        print("\n(stopped - summarising what was captured)")
    except (OSError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1

    if args.save:
        write_pcap(args.save, saved)
        print("Saved %d packet(s) to %s" % (len(saved), args.save))

    if args.json:
        print(json.dumps(analyzer.summary(), indent=2))
    else:
        print_report(analyzer, args.verbose)
    return 0


if __name__ == "__main__":
    sys.exit(main())
