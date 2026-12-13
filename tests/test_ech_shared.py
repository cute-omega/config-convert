import asyncio
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

from utils import (  # noqa: E402
    extract_ech_from_https_text,
    fetch_shared_ech,
)

ECH = "AEX+DQBB5gAgACBt8wgCr0osWwi2jUuHYRqdc5TnkGxvFUnpG9lE5Li3OQAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA="


class EchSharedTest(unittest.TestCase):
    def test_extract_ech(self):
        text = f'1 . alpn="h2" ipv4hint=162.159.135.79 ech="{ECH}"'
        self.assertEqual(extract_ech_from_https_text(text), ECH)

    def test_extract_ech_is_case_insensitive(self):
        text = f'1 . ECH="{ECH}"'
        self.assertEqual(extract_ech_from_https_text(text), ECH)

    def test_extract_ech_missing(self):
        self.assertIsNone(extract_ech_from_https_text('1 . alpn="h2"'))

    def test_extract_ech_bad_base64(self):
        self.assertIsNone(extract_ech_from_https_text('1 . ech="not base64!"'))

    def test_fetch_shared_ech_uses_first_valid_answer(self):
        async def fake(domain, record_type, nameserver, timeout=5.0):
            if nameserver == "https://first/dns-query":
                return []
            return [f'1 . ech="{ECH}"']

        with patch("utils.query_dns_records_async", fake):
            value, source = asyncio.run(
                fetch_shared_ech(
                    "cloudflare-ech.com",
                    ["https://first/dns-query", "https://second/dns-query"],
                )
            )
        self.assertEqual(value, ECH)
        self.assertEqual(source, "https://second/dns-query")

    def test_fetch_shared_ech_skips_plain_dns(self):
        calls: list[str] = []

        async def fake(domain, record_type, nameserver, timeout=5.0):
            calls.append(nameserver)
            return [f'1 . ech="{ECH}"']

        with patch("utils.query_dns_records_async", fake):
            value, source = asyncio.run(
                fetch_shared_ech(
                    "cloudflare-ech.com",
                    ["1.1.1.1", "https://dns.example/dns-query"],
                )
            )
        self.assertEqual(value, ECH)
        self.assertEqual(source, "https://dns.example/dns-query")
        self.assertEqual(calls, ["https://dns.example/dns-query"])

    def test_fetch_shared_ech_all_fail(self):
        async def fail(domain, record_type, nameserver, timeout=5.0):
            raise RuntimeError("dns down")

        with patch("utils.query_dns_records_async", fail):
            value, source = asyncio.run(
                fetch_shared_ech(
                    "cloudflare-ech.com",
                    ["https://first/dns-query", "https://second/dns-query"],
                )
            )
        self.assertIsNone(value)
        self.assertIsNone(source)

    def test_fetch_shared_ech_times_out(self):
        async def slow(domain, record_type, nameserver, timeout=5.0):
            await asyncio.sleep(10)

        with patch("utils.query_dns_records_async", slow):
            value, source = asyncio.run(
                fetch_shared_ech(
                    "cloudflare-ech.com",
                    ["https://slow/dns-query"],
                    timeout=0.05,
                )
            )
        self.assertIsNone(value)
        self.assertIsNone(source)


if __name__ == "__main__":
    unittest.main()
