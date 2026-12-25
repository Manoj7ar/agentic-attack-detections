"""Unit tests for CloudWatch Logs Insights query generation."""
import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import cloudwatch as cw  # noqa: E402
from sigma import types as T  # noqa: E402


class CloudWatchRegexEscaping(unittest.TestCase):
    def test_slash_after_escaped_backslash_is_escaped(self):
        insights = cw.Insights("access_log")
        leaves = insights.leaf("cs-uri-stem", T.SigmaRegularExpression(r"\\/admin"))
        self.assertEqual(len(leaves), 1)
        key, rx, text = leaves[0]
        self.assertIsNone(text)
        self.assertEqual(rx, r"\\\/admin")

    def test_already_escaped_slash_is_not_double_escaped(self):
        insights = cw.Insights("access_log")
        leaves = insights.leaf("cs-uri-stem", T.SigmaRegularExpression(r"\/admin"))
        self.assertEqual(len(leaves), 1)
        _, rx, _ = leaves[0]
        self.assertEqual(rx, r"\/admin")


class CloudWatchWafHeaders(unittest.TestCase):
    def query_regex(self):
        insights = cw.Insights("aws_waf")
        leaves = insights.leaf("cs-headers", T.SigmaString("X-ARTX-KEY"))
        key, rx, text = leaves[0]
        self.assertIsNone(text)
        rendered = cw.Insights.render_group(key, [rx])
        body = rendered.split(" like /", 1)[1][:-1]
        flags = re.IGNORECASE
        if body.startswith("(?i)"):
            body = body[4:]
        return re.compile(body, flags)

    def waf_line(self, headers, uri="/"):
        record = {"httpRequest": {"headers": [{"name": n, "value": v} for n, v in headers], "uri": uri, "args": ""}}
        return json.dumps(record, separators=(",", ":"))

    def test_header_matches_after_a_bracket_in_an_earlier_value(self):
        # AWS WAF logs keep headers as a JSON array. A "]" in an earlier value, such as a user agent,
        # must not hide a later X-ARTX-KEY header.
        rx = self.query_regex()
        hit = self.waf_line([("User-Agent", "Mozilla/5.0 [en]"), ("X-ARTX-KEY", "1")])
        miss = self.waf_line([("User-Agent", "Mozilla/5.0 [en]"), ("Accept", "*/*")])
        uri_only = self.waf_line([("Accept", "*/*")], uri="/X-ARTX-KEY")
        self.assertIsNotNone(rx.search(hit))
        self.assertIsNone(rx.search(miss))
        self.assertIsNone(rx.search(uri_only))


if __name__ == "__main__":
    unittest.main()
