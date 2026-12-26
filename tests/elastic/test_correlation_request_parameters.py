"""Elastic harvest correlations count a CloudTrail request parameter the AWS integration does not store as its own field.

    python3 -m unittest discover -s tests/elastic -p 'test_*.py'
"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elastic_values import esql_request_parameter_count  # noqa: E402

HARVESTS = ("aws_ec2_user_data_harvest", "aws_secretsmanager_harvest")


class CorrelationRequestParameters(unittest.TestCase):
    def test_generated_queries_read_the_request_parameter_string(self):
        for name in HARVESTS:
            query = (ROOT / "generated" / "elastic_esql" / "general" / "correlations" / f"{name}.txt").read_text()
            with self.subTest(rule=name):
                self.assertNotIn("requestParameters.", query)
                self.assertIn("count_distinct(counted_request_parameter)", query)
                self.assertIn("aws.cloudtrail.request_parameters", query)

    def test_import_queries_read_the_request_parameter_string(self):
        ndjson = ROOT / "generated" / "elastic_ndjson" / "agentic-attack-detections.ndjson"
        queries = [json.loads(line).get("query", "") for line in ndjson.read_text().splitlines()]
        harvests = [q for q in queries if "counted_request_parameter" in q or "count_distinct(requestParameters." in q]
        self.assertEqual(len(harvests), 2)
        for query in harvests:
            self.assertNotIn("requestParameters.", query)
            self.assertIn("REPLACE(aws.cloudtrail.request_parameters", query)

    def test_other_queries_are_left_alone(self):
        query = "from * | stats value_count=count_distinct(event.action) by timebucket, user.name"
        self.assertEqual(esql_request_parameter_count(query), query)


if __name__ == "__main__":
    unittest.main()
