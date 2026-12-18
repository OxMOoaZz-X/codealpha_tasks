#!/usr/bin/env python3
"""Tests for sniffer.py. Standard library only: python3 -m unittest discover tests"""

import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "sample"))

import make_sample_pcap  # noqa: E402
import sniffer  # noqa: E402


class PcapReaderTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.path = os.path.join(self.tmpdir, "t.pcap")
        make_sample_pcap.write_pcap(self.path, make_sample_pcap.build_packets())

    def test_reads_every_packet(self):
        frames = list(sniffer.read_pcap(self.path))
        self.assertEqual(len(frames), 23)

    def test_rejects_non_pcap(self):
        bad = os.path.join(self.tmpdir, "bad.pcap")
        with open(bad, "wb") as fh:
            fh.write(b"not a capture file at all")
        with self.assertRaises(ValueError):
            list(sniffer.read_pcap(bad))


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.frames = [f for _, f in make_sample_pcap.build_packets()]

    def test_arp_is_labelled(self):
        kinds = [sniffer.parse_frame(f)["kind"] for f in self.frames]
        self.assertIn("ARP", kinds)
        self.assertIn("IPv6", kinds)

    def test_tcp_ports_and_flags(self):
        packets = [sniffer.parse_frame(f) for f in self.frames]
        http = [p for p in packets if p["kind"] == "IPv4"
                and p["ip"]["protocol"] == 6 and p["l4"]["dst_port"] == 80]
        self.assertTrue(http, "expected at least one packet to port 80")
        self.assertIn("SYN", http[0]["l4"]["flag_names"])

    def test_checksum_detects_corruption(self):
        packets = [sniffer.parse_frame(f) for f in self.frames]
        bad = [p for p in packets if p["kind"] == "IPv4" and not p["ip"]["checksum_ok"]]
        self.assertEqual(len(bad), 1, "the sample has exactly one broken checksum")

    def test_valid_checksum_roundtrip(self):
        # A header built with a correct checksum must sum to zero.
        header = make_sample_pcap.ipv4("192.168.1.50", "93.184.216.34", 6, b"")
        self.assertEqual(sniffer.checksum16(header), 0)


class AnalyzerTests(unittest.TestCase):
    def setUp(self):
        self.analyzer = sniffer.Analyzer()
        for ts, frame in make_sample_pcap.build_packets():
            self.analyzer.add(ts, frame)
        self.summary = self.analyzer.summary()

    def test_counts(self):
        self.assertEqual(self.summary["packets"], 23)
        self.assertEqual(self.summary["protocols"]["TCP"], 18)

    def test_flags_cleartext_http(self):
        self.assertIn("HTTP", self.summary["cleartext_services"])
        self.assertNotIn("HTTPS", self.summary["cleartext_services"])

    def test_flags_port_scan(self):
        joined = " ".join(self.summary["findings"])
        self.assertIn("port scan", joined)
        self.assertIn("192.168.1.66", joined)

    def test_scan_syns_do_not_count_as_cleartext(self):
        # The scanner touches ports 21, 23 and 25 with bare SYNs. Those are
        # probes, not FTP/Telnet/SMTP traffic, and must not be reported as such.
        self.assertNotIn("FTP", self.summary["cleartext_services"])
        self.assertNotIn("Telnet", self.summary["cleartext_services"])

    def test_clean_capture_reports_no_findings(self):
        clean = sniffer.Analyzer()
        https_only = make_sample_pcap.build_packets()[5:8]
        for ts, frame in https_only:
            clean.add(ts, frame)
        self.assertIn("No cleartext protocols", clean.findings()[0])


class PayloadAndSaveTests(unittest.TestCase):
    def setUp(self):
        self.records = make_sample_pcap.build_packets()

    def test_preview_off_by_default(self):
        for ts, frame in self.records:
            line = sniffer.describe_packet(ts, sniffer.parse_frame(frame))
            self.assertNotIn("|", line)

    def test_preview_shows_cleartext_http(self):
        lines = [sniffer.describe_packet(ts, sniffer.parse_frame(f), True)
                 for ts, f in self.records]
        self.assertTrue(any("| GET" in l or "|GET" in l.replace(" ", "") for l in lines),
                        "an HTTP request should be readable in the preview")

    def test_preview_is_printable_and_capped(self):
        out = sniffer.payload_preview(bytes(range(256)) * 2)
        self.assertEqual(len(out), sniffer.PAYLOAD_PREVIEW_BYTES)
        self.assertTrue(all(32 <= ord(c) < 127 for c in out))

    def test_save_round_trips(self):
        path = os.path.join(tempfile.mkdtemp(), "out.pcap")
        sniffer.write_pcap(path, self.records)
        back = list(sniffer.read_pcap(path))
        self.assertEqual([f for _, f in back], [f for _, f in self.records])


class OffloadTests(unittest.TestCase):
    def test_local_bad_checksum_is_offload_not_corruption(self):
        records = make_sample_pcap.build_packets()
        bad = [f for _, f in records if not sniffer.parse_frame(f).get("ip", {"checksum_ok": True})["checksum_ok"]]
        self.assertTrue(bad)
        src = sniffer.parse_frame(bad[0])["ip"]["src"]
        a = sniffer.Analyzer(local_ips={src})
        for ts, f in records:
            a.add(ts, f)
        self.assertEqual(a.checksum_errors, 0)
        self.assertEqual(a.offloaded_checksums, len(bad))
        self.assertTrue(any("offloading" in line for line in a.findings()))

    def test_remote_bad_checksum_still_reported(self):
        a = sniffer.Analyzer(local_ips={"198.51.100.250"})
        for ts, f in make_sample_pcap.build_packets():
            a.add(ts, f)
        self.assertEqual(a.checksum_errors, 1)
        self.assertEqual(a.offloaded_checksums, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
