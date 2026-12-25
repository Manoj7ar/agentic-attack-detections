"""Splunk searches built from Sigma rules must use CIM field names.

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


class FileImageField(unittest.TestCase):
    def test_file_event_image_maps_to_cim_image(self):
        # CIM Endpoint.Filesystem names the process that wrote the file "image".
        # Splunk field names are case-sensitive, so a search for Image misses that data.
        self.assertEqual(build_splunk.CIM_FIELDS["file_event"].get("Image"), "image")

    def test_cochise_run_log_search_uses_cim_image(self):
        searches = {name: settings["search"] for _, name, settings in build_splunk.sigma_searches()}
        search = searches["Cochise - AI Pentest Agent Run Log Created"]
        self.assertIn('image="*python*"', search)
        self.assertNotIn("Image=", search)

    def test_assistant_settings_search_filters_on_cim_image(self):
        searches = {name: settings["search"] for _, name, settings in build_splunk.sigma_searches()}
        search = searches["AI agent behaviors - AI Assistant or Editor Settings Written by Another Process"]
        self.assertIn("image IN (", search)
        self.assertNotIn("Image IN (", search)


if __name__ == "__main__":
    unittest.main()
