# Task 1 - Network Sniffer

**CodeAlpha Cyber Security Internship · Moaz Alaa · December 2026**

## Objective

Capture network traffic, display what each packet carries (addresses,
protocols, ports, payload), and understand how data flows through the network
layer by layer.

## Approach

The analyser is plain Python. Live capture uses Scapy on Windows (with Npcap)
or a raw socket on Linux, but every frame - live or from a file - goes through
the same hand-written parsers, so every field shown is a field the code decodes
itself:

1. **Ethernet** - destination MAC, source MAC, EtherType. `0x0800` means IPv4
   follows, `0x0806` is ARP, `0x86DD` is IPv6.
2. **IPv4** - the first byte packs version and header length (`(byte & 0x0F) * 4`).
   Protocol `6` is TCP, `17` is UDP, `1` is ICMP. The header checksum is
   recomputed and compared.
3. **TCP / UDP / ICMP** - ports, TCP flags (SYN, ACK, PSH...), payload length,
   ICMP type and code.
4. **Analyser** - counts packets, bytes, protocols, top talkers and destination
   ports, then reports findings.

It can also read a classic `.pcap` and save a live capture to one, so the
output can be checked against Wireshark.

## Design decisions

- **Payload preview is opt-in.** `--payload` shows the first 48 printable bytes.
  That is enough to show a cleartext HTTP request or DNS name, and to show that
  HTTPS is unreadable. It is not enough to make the tool a credential collector.
- **Probes are not traffic.** A SYN to port 21 is a knock, not FTP. A cleartext
  service is only counted when the packet carries a payload or the ACK flag.
  Bare SYNs are counted separately, per source, for the port-scan finding.
- **The scan finding is a threshold, not a verdict.** Ten or more distinct
  ports from one source with bare SYNs is reported as "scan-shaped".

## Testing

`sample/make_sample_pcap.py` builds a synthetic 23-frame capture from
documentation address ranges: ARP, DNS, a TCP handshake with an HTTP GET,
HTTPS, ICMP, IPv6, a twelve-port scan, and one deliberately broken checksum.

Fifteen unit tests cover the reader, the parsers, the checksum, each finding,
the payload preview (off by default, printable, capped) and the `.pcap` writer.

```
python3 -m unittest discover -s tests
Ran 15 tests - OK
```

## Result on the sample capture

| Metric | Value |
| --- | --- |
| Packets | 23 |
| Bytes | 1275 |
| Frame types | ARP 1, IPv4 21, IPv6 1 |
| IP protocols | TCP 18, UDP 2, ICMP 1 |

Findings:

1. Two packets on HTTP - cleartext, readable by anyone on the path.
2. `192.168.1.66` sent bare SYNs to 12 different ports - scan shape.
3. One packet with a bad IPv4 header checksum.

The HTTPS packets correctly raised nothing.

## Limitations

- Classic `.pcap` only (Wireshark: *File > Save As > Wireshark/tcpdump - pcap*),
  Ethernet frames only, no VLAN tags, no IPv6 header parsing, no stream
  reassembly.
- The scan heuristic can be tripped by legitimate tools such as health checks.
- Capture only traffic on networks you own or are authorised to monitor.

## Key takeaways

- A port number says where a packet is aimed, not what it is. Separating a
  probe from a real exchange is what makes the findings meaningful.
- Encryption is visible in practice: the same preview that reads an HTTP
  request in plain text shows only noise for HTTPS.
