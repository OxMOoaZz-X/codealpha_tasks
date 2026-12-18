# Network Sniffer

A small packet analyser written in plain Python. It reads a capture file (or
listens on an interface) and answers three questions: what protocols are on the
wire, who is talking to whom, and does anything look wrong.

Built as Task 1 of the CodeAlpha Cyber Security internship.

## What it does

- Parses Ethernet, IPv4, TCP, UDP and ICMP headers by hand, so you can see
  exactly where every field comes from.
- Summarises a capture: packet and byte counts, protocol mix, top talkers,
  top destination ports.
- Flags three things worth a second look:
  - traffic to cleartext services (HTTP, FTP, Telnet, SMTP, POP3, IMAP, SNMP),
  - one host sending bare SYNs to many ports (port-scan shape),
  - IPv4 packets whose header checksum does not add up.
- Shows a short payload preview only when you ask (`--payload`), which is
  enough to see why cleartext HTTP or DNS is readable by anyone on the path.
- Captures live on Windows (Scapy + Npcap) or Linux (raw socket), and can save
  what it caught to a `.pcap` you can open in Wireshark.

## Requirements

Python 3.8 or newer. File mode uses the standard library only.

Live capture:

- **Windows:** `pip install scapy`, install [Npcap](https://npcap.com) with
  "WinPcap API-compatible Mode" ticked, and run the terminal as Administrator.
- **Linux:** run with `sudo` and name the interface (`--live eth0`).

## Files

```
sniffer.py                     the analyser
sample/make_sample_pcap.py     builds the synthetic capture
sample/sample_traffic.pcap     the capture it builds (committed, 23 packets)
tests/test_sniffer.py          17 tests
```

## Quick start

```bash
python3 sniffer.py --read sample/sample_traffic.pcap
```

Output:

```
==================================================================
Capture summary
==================================================================
Packets        : 23
Bytes          : 1275
Duration (s)   : 0.034
Frame types    : ARP=1, IPv4=21, IPv6=1
IP protocols   : UDP=2, TCP=18, ICMP=1
Top sources    : 192.168.1.66=12, 192.168.1.50=7, 93.184.216.34=1, 10.0.0.9=1
Top dests      : 192.168.1.10=12, 93.184.216.34=5, 8.8.8.8=2, 192.168.1.50=2
Top dest ports : 443=3, 80=2, 53=1, 51001=1, 20=1

Findings
  - 2 packet(s) on HTTP. That traffic is readable by anyone on the path; prefer the encrypted equivalent.
  - 192.168.1.66 sent bare SYNs to 12 different ports (12 SYN packets) - looks like a port scan, not a normal client.
  - 1 packet(s) had a bad IPv4 header checksum - corruption or a hand-crafted frame.
```

Rebuild the sample capture at any time:

```bash
python3 sample/make_sample_pcap.py
```

## Options

| Flag | Meaning |
| --- | --- |
| `--read FILE` | parse a classic `.pcap` file |
| `--live [IFACE]` | capture live; the interface is optional on Windows |
| `--limit N` | stop after N packets (or press Ctrl+C - you still get the summary) |
| `-v` | one line per packet |
| `--payload` | with `-v`, add a 48-byte printable payload preview |
| `--save FILE` | also write the captured frames to a `.pcap` |
| `--json` | print the summary as JSON |

Examples:

```bash
python3 sniffer.py --read sample/sample_traffic.pcap -v
python3 sniffer.py --read sample/sample_traffic.pcap --json
python sniffer.py --live --limit 100 -v --payload --save capture.pcap   # Windows, admin
sudo python3 sniffer.py --live eth0 --limit 200                       # Linux
```

`-v` output looks like this:

```
1700000000.002000  192.168.1.50    -> 93.184.216.34    TCP   51001 -> 80 [SYN] len=0
1700000000.004000  192.168.1.50    -> 93.184.216.34    TCP   51001 -> 80 [PSH,ACK] len=31
```

## How the parsing works

1. **pcap container.** 24-byte global header gives byte order and link type;
   each record after it is a 16-byte header plus the raw frame.
2. **Ethernet.** 14 bytes: destination MAC, source MAC, EtherType. `0x0800`
   means IPv4 follows, `0x0806` is ARP, `0x86DD` is IPv6.
3. **IPv4.** The first byte packs version and header length, so the header size
   is `(byte & 0x0F) * 4`. Protocol `6` is TCP, `17` is UDP, `1` is ICMP.
   The header checksum is recomputed and compared.
4. **TCP/UDP.** Ports, sequence and ack numbers, then the flag bits. The top
   four bits of the offset word are the TCP header length in 32-bit words.

## Tests

```bash
python3 -m unittest discover -s tests
```

The suite builds a capture, then checks the reader, the header parsers, the
checksum, and each finding. It also pins one specific behaviour: a scan that
touches ports 21, 23 and 25 must not be reported as FTP, Telnet or SMTP traffic.

## Limits, stated plainly

- On Windows, outgoing packets are often captured before the network card fills
  in the IPv4 checksum (checksum offloading). Live mode recognises this machine's
  own addresses and reports those separately instead of calling them corrupt.
- Reads classic `.pcap` only. `.pcapng` is rejected with a clear message.
- No IP reassembly, no TCP stream reassembly, no VLAN tags, no IPv6 headers.
- On Windows, a Wi-Fi adapter may hide some frames depending on the driver;
  if you see few packets, pick another interface with `--live "Wi-Fi"`.
  List them with `python -c "from scapy.all import conf; print(conf.ifaces)"`.
- HTTPS payloads are encrypted, so the preview is unreadable bytes there.
  That is the point the preview exists to show.
- The scan heuristic is a threshold, not a detector. Ten ports from one source
  is a hint, nothing more.

## Use it on your own network only

Capture traffic you own or have written permission to inspect. Reading other
people's traffic is a legal problem before it is a technical one.
