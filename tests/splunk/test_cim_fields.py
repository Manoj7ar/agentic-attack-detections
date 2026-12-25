"""Splunk searches built from Sigma web rules must use CIM Web field names.

    python3 -m unittest discover -s tests/splunk -p 'test_*.py' -v
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import build_splunk  # noqa: E402


class WebStatusField(unittest.TestCase):
    def test_sc_status_maps_to_cim_status(self):
        self.assertEqual(build_splunk.CIM_FIELDS["webserver"].get("sc-status"), "status")

    def test_php_uploads_search_uses_cim_status(self):
        searches = {name: settings["search"] for _, name, settings in build_splunk.sigma_searches()}
        search = searches["General intrusion - PHP File Executed From an Uploads Folder"]
        self.assertIn("status=200", search)
        self.assertNotIn("sc-status", search)


if __name__ == "__main__":
    unittest.main()
