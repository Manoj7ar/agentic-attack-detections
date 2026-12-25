"""The ECS pipeline in tools/convert.py leaves no Sigma field name in an Elastic query.

    python3 -m unittest discover -s tests/elastic -p 'test_*.py'

An ECS index has no TargetFilename or cs-method field, so a query that keeps a Sigma name matches nothing there.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from convert import ecs  # noqa: E402
from sigma.backends.elasticsearch import ESQLBackend, LuceneBackend  # noqa: E402
from sigma.collection import SigmaCollection  # noqa: E402


def rule(logsource, detection):
    return SigmaCollection.from_yaml(f"""
title: Test
id: 5b0f4a52-3a0e-4f53-9d38-6a3c1d0e4e11
status: test
logsource:
{logsource}
detection:
{detection}
    condition: selection
""")


# (logsource, detection, ECS fields the query must use, Sigma fields it must not)
CASES = [
    ("    category: file_event\n    product: linux",
     "    selection:\n        TargetFilename|endswith: '/.agent/state.json'\n        Image|endswith: '/python3'",
     ["file.path", "process.executable"], ["TargetFilename", "Image"]),
    ("    category: file_event",
     "    selection:\n        TargetFilename|contains: '/.agent/'",
     ["file.path"], ["TargetFilename"]),
    ("    category: webserver",
     "    selection:\n        cs-method: 'PUT'\n        cs-referer|contains: 'marker'",
     ["http.request.method", "http.request.referrer"], ["cs-method", "cs-referer"]),
    ("    category: proxy",
     "    selection:\n        cs-method: 'POST'\n        c-uri|contains: '/agent/download'",
     ["http.request.method", "url.original"], ["cs-method", "c-uri"]),
    ("    product: aws\n    service: cloudtrail",
     "    selection:\n        userIdentity.type: 'Root'\n        userIdentity.invokedBy: null\n"
     "        userIdentity.principalId|endswith: ':i-0123456789abcdef0'\n        eventType: 'AwsApiCall'",
     ["aws.cloudtrail.user_identity.type", "aws.cloudtrail.user_identity.invoked_by", "user.id", "aws.cloudtrail.event_type"],
     ["userIdentity", "eventType"]),
    ("    product: aws\n    service: cloudtrail",
     "    selection:\n        requestParameters.attribute: 'userData'\n        requestParameters.network.public: true\n"
     "        requestParameters.roleArn|contains: 'AdminRole'\n        requestParameters.userData: null",
     ["aws.cloudtrail.request_parameters"], ["requestParameters"]),
    ("    product: okta\n    service: okta",
     "    selection:\n        client.userAgent.rawUserAgent|contains: 'agent/'",
     ["user_agent.original"], ["rawUserAgent"]),
    ("    category: registry_set\n    product: windows",
     "    selection:\n        TargetObject|endswith: '\\Run\\Updater'\n        Details|contains: 'powershell'",
     ["registry.path", "registry.data.strings"], ["Details", "winlog.event_data.Details"]),
]


class EcsFieldNames(unittest.TestCase):
    def test_no_sigma_field_names(self):
        for backend in (LuceneBackend, ESQLBackend):
            for logsource, detection, ecs_fields, sigma_fields in CASES:
                query = "\n".join(backend(processing_pipeline=ecs()).convert(rule(logsource, detection)))
                with self.subTest(backend=backend.__name__, logsource=logsource):
                    for field in ecs_fields:
                        self.assertIn(field, query)
                    for field in sigma_fields:
                        self.assertNotIn(field, query)


if __name__ == "__main__":
    unittest.main()
