import struct
import tempfile
import unittest
from pathlib import Path

from netsleuth.analyze import analyze, parse_dns_query
from netsleuth.pcap import read_packets

SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "lab_capture.pcap"


class SampleCaptureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packets = read_packets(SAMPLE)
        cls.results = analyze(cls.packets)
        cls.titles = {f.title for f in cls.results.findings}

    def test_reads_all_packets(self):
        self.assertEqual(len(self.packets), 275)

    def test_finds_port_scan(self):
        self.assertIn("Port scan", self.titles)

    def test_finds_arp_spoofing(self):
        self.assertIn("Possible ARP spoofing", self.titles)

    def test_finds_cleartext_credentials_and_masks_passwords(self):
        f = next(f for f in self.results.findings if f.title == "Credentials sent in clear text")
        joined = " ".join(f.evidence)
        self.assertIn("labadmin", joined)
        self.assertNotIn("Summer2026", joined)
        self.assertNotIn("Welcome1", joined)

    def test_finds_random_dns(self):
        self.assertIn("Suspicious DNS lookups", self.titles)

    def test_normal_domains_not_flagged(self):
        f = next(f for f in self.results.findings if f.title == "Suspicious DNS lookups")
        self.assertFalse(any("google" in e for e in f.evidence))


class DnsTests(unittest.TestCase):
    def test_parse_query(self):
        q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" \
            b"\x06github\x03com\x00\x00\x01\x00\x01"
        self.assertEqual(parse_dns_query(q), ("github.com", 1))

    def test_response_ignored(self):
        q = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x06github\x03com\x00\x00\x01\x00\x01"
        self.assertIsNone(parse_dns_query(q))


class PcapngTests(unittest.TestCase):
    def test_reads_pcapng(self):
        """Wrap the first sample frame in a minimal pcapng file."""
        data = SAMPLE.read_bytes()
        incl = struct.unpack("<I", data[24 + 8:24 + 12])[0]
        frame = data[24 + 16:24 + 16 + incl]
        pad = (4 - len(frame) % 4) % 4

        def block(btype, body):
            n = 12 + len(body)
            return struct.pack("<II", btype, n) + body + struct.pack("<I", n)

        shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        idb = block(1, struct.pack("<HHI", 1, 0, 65535))
        epb = block(6, struct.pack("<IIIII", 0, 0, 1000, len(frame), len(frame)) + frame + b"\0" * pad)
        with tempfile.NamedTemporaryFile(suffix=".pcapng", delete=False) as f:
            f.write(shb + idb + epb)
        pkts = read_packets(f.name)
        self.assertEqual(len(pkts), 1)
        self.assertEqual(pkts[0].proto, "UDP")


if __name__ == "__main__":
    unittest.main()
