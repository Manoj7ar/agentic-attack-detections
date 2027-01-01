"""Every address in the Elastic indicator file is one the indicator match rule can compare.

    python3 -m unittest discover -s tests/elastic -p 'test_*.py'

threat.indicator.ip is an ip field. It holds one address, and the rule matches an event's address against the whole
value, so a range row in iocs/indicators.csv has to arrive as its single addresses.
"""
import ipaddress
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import build_elastic  # noqa: E402


def row(kind, value):
    return {"type": kind, "value": value, "confidence": "medium", "context": "test row", "actor": "", "source": "test",
            "source_url": "https://example.com/report", "reported": "2026-11-13", "review_by": "2099-01-01", "framework": "artex"}


def addresses(rows):
    with mock.patch.object(build_elastic.build_feeds, "load", return_value=rows):
        return [d["threat.indicator.ip"] for d in build_elastic.indicator_docs() if "threat.indicator.ip" in d]


class IndicatorAddresses(unittest.TestCase):
    def test_a_range_is_written_out_as_single_addresses(self):
        found = addresses([row("ipv4", "192.0.2.8/30"), row("ipv4", "198.51.100.7"), row("ipv6", "2001:db8::/127")])
        self.assertEqual(sorted(found), sorted(["192.0.2.8", "192.0.2.9", "192.0.2.10", "192.0.2.11", "198.51.100.7",
                                                "2001:db8::", "2001:db8::1"]))

    def test_a_range_too_large_to_list_stops_the_build(self):
        with self.assertRaises(SystemExit):
            addresses([row("ipv4", "192.0.2.0/23")])

    def test_the_feed_holds_no_range(self):
        for doc in build_elastic.indicator_docs():
            if "threat.indicator.ip" in doc:
                with self.subTest(address=doc["threat.indicator.ip"]):
                    ipaddress.ip_address(doc["threat.indicator.ip"])  # raises ValueError on a range


if __name__ == "__main__":
    unittest.main()
