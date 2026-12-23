"""Tests for the Star discovery responder.

Run from the repo root:  python3 -m unittest discover tests
"""
import os
import sys
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
import star_discovery as d  # noqa: E402

CAPTURE = os.path.join(ROOT, "research", "discovery", "capture.pcap")
REPLY_START = b"STR_BCAST" + bytes(7) + b"RS1.0.1"
REPLY_LEN = 302

# Bytes that belong to one device or network: MAC, IP, mask, gateway, and a
# counter at 0x88.
DEVICE_BYTES = (set(range(0x4E, 0x54)) | set(range(0x58, 0x5C))
                | set(range(0x6C, 0x74)) | {0x88})


def query(version: bytes) -> bytes:
    return b"STR_BCAST" + bytes(7) + version + b"\x00\x00\x1c" + b"d1"


class ReplyTest(unittest.TestCase):
    def test_matches_a_real_printer(self):
        """An unknown model name makes Shopify POS on iPad refuse to print."""
        with open(CAPTURE, "rb") as f:
            pcap = f.read()
        start = pcap.index(REPLY_START)
        real = pcap[start:start + REPLY_LEN]
        ours = d.build_response("192.0.2.10", "02:00:00:00:00:01",
                                d.FULL_MODEL, 9100)
        self.assertEqual(len(ours), REPLY_LEN)
        differs = {i for i in range(REPLY_LEN) if ours[i] != real[i]}
        self.assertEqual(differs - DEVICE_BYTES, set())


class QueryVersionTest(unittest.TestCase):
    def test_rq1_is_answered(self):
        self.assertTrue(d.is_discovery_query(query(b"RQ1.0.0")))
        self.assertFalse(d.is_other_version_query(query(b"RQ1.0.0")))

    def test_rq4_is_ignored(self):
        self.assertTrue(d.is_other_version_query(query(b"RQ4.0.0")))

    def test_bare_magic_is_still_accepted(self):
        self.assertTrue(d.is_discovery_query(b"STR_BCAST"))
        self.assertFalse(d.is_other_version_query(b"STR_BCAST"))


if __name__ == "__main__":
    unittest.main()
