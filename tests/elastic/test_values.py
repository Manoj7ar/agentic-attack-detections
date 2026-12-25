"""Sigma regexes and case-folded host names rewritten for Elasticsearch match what Sigma matches.

    python3 -m unittest discover -s tests/elastic -p 'test_*.py'

A Lucene regex must match the whole value, so each rewrite is checked with Python's fullmatch against the original
regex's search. The rewrites use only syntax that means the same in both.
"""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from elastic_values import folded_regex, lucene_regex, request_parameter_regex  # noqa: E402
from sigma.types import SigmaBool, SigmaRegularExpression, SigmaString  # noqa: E402

CASES = [
    (r"^/(api/)?nx-[0-9a-f]{16}$", ["/nx-0123456789abcdef", "/api/nx-0123456789abcdef"],
     ["/x/nx-0123456789abcdef", "/nx-0123456789abcdef/", "/nx-0123"]),
    (r"/(artex[-_](i\d|probe)|ptx-i\d|hermes-h\d)", ["/v2/artex-i3/manifests/x", "/v2/x/ptx-i9", "/hermes-h1"],
     ["/v2/artex-ix", "/v2/ptx-i", "artex-i3"]),
    (r"(^|[/\\\s])hermes(\.exe)?(\s|$)|hermes_cli|run_agent\.py|/\.hermes/",
     ["hermes", "/usr/bin/hermes --yolo", "C:\\x\\hermes.exe run", "python run_agent.py", "cat ~/.hermes/x"],
     ["xhermes", "hermesx", "/usr/bin/hermes.exe2", "run_agentxpy"]),
    (r"((pip|pipx)\s+install|uvx)\s(.*\s)?[\"']?strix-agent", ["pip install strix-agent", "uvx --from x 'strix-agent"],
     ["pip installstrix-agent", "pip show strix-agent"]),
    (r"a.*?b+?c", ["xxaxxbbcxx"], ["acb"]),
]


class LuceneRegex(unittest.TestCase):
    def test_same_matches(self):
        for regex, hits, misses in CASES:
            lucene = lucene_regex(regex)
            for value in hits + misses:
                with self.subTest(regex=regex, value=value):
                    self.assertEqual(bool(re.search(regex, value)), bool(re.fullmatch(lucene, value)), lucene)
            for value in hits:
                self.assertTrue(re.search(regex, value), f"case {value!r} should match {regex!r}")
            for value in misses:
                self.assertFalse(re.search(regex, value), f"case {value!r} should not match {regex!r}")

    def test_ignorecase(self):
        lucene = lucene_regex(r"^ab[c-e]\d$", ignorecase=True)
        for value in ("abc1", "ABD2", "aBe3"):
            self.assertTrue(re.fullmatch(lucene, value), lucene)
        self.assertFalse(re.fullmatch(lucene, "abf1"))

    def test_ignorecase_character_class_trailing_hyphen(self):
        lucene = lucene_regex(r"^[a-z-]+$", ignorecase=True)
        for value in ("abc", "ABC", "a-B-"):
            self.assertTrue(re.fullmatch(lucene, value), lucene)
        self.assertFalse(re.fullmatch(lucene, "a_b"))

        lucene_single = lucene_regex(r"^[a-]+$", ignorecase=True)
        for value in ("a", "A", "a-A"):
            self.assertTrue(re.fullmatch(lucene_single, value), lucene_single)
        self.assertFalse(re.fullmatch(lucene_single, "b"))

    def test_lucene_operators_escaped(self):
        self.assertEqual(lucene_regex(r'^a"b#c@d&e<f>g~h$'), r'a\"b\#c\@d\&e\<f\>g\~h')

    def test_unsupported(self):
        for regex in (r"\bword", r"a(?=b)", r"a^b", r"(?i)abc", r"foo)"):
            with self.subTest(regex=regex), self.assertRaises(ValueError):
                lucene_regex(regex)


class FoldedHostNames(unittest.TestCase):
    def test_folded(self):
        lucene = folded_regex(SigmaString("*.Artex.lol"))
        for value in ("a.artex.lol", "X.ARTEX.LOL"):
            self.assertTrue(re.fullmatch(lucene, value), lucene)
        for value in ("artex.lol", "a.artexalol", "a.artex.lol.example"):
            self.assertFalse(re.fullmatch(lucene, value), lucene)


class RequestParameters(unittest.TestCase):
    """The AWS integration stores requestParameters as one string, {name=value, other={name=value}}."""

    CASES = [
        ("attribute", SigmaString("userData"),
         ["{attribute=userData}", "{instanceId=i-1, attribute=userData, value=x}", "{attribute=USERDATA}"],
         ["{attribute=userDataX}", "{myattribute=userData}", "{attribute=instanceType, value=userData}"]),
        ("roleArn", SigmaString("*AdminRole*"),
         ["{roleArn=arn:aws:iam::111122223333:role/AdminRole, roleSessionName=x}", "{roleArn=AdminRole}"],
         ["{roleArn=arn:aws:iam::111122223333:role/reader, roleSessionName=AdminRole}"]),
        ("network.public.value", SigmaBool(True),
         ["{network={public={value=true}}, id=1}", "{network={id=1, public={value=true}}}"],
         ["{network={public={value=false}}}", "{public={value=true}}", "{network={public={}}, value=true}"]),
        ("x-amz-acl", SigmaString("public-read"),
         ["{x-amz-acl=public-read}", "{x-amz-acl=[public-read]}", "{x-amz-acl=[private, public-read], key=a}"],
         ["{x-amz-acl=public-read-write}", "{x-amz-acl=[private], key=public-read}"]),
        ("profile.name", SigmaRegularExpression(lucene_regex(r"^adm\d$")),
         ["{profile={name=adm1}}", "{profile={arn=a, name=adm2}, minCount=1}"], ["{profile={name=adm12}}", "{name=adm1}"]),
        ("userData", None, ["{userData=<sensitiveDataRemoved>}", "{instanceId=i-1, userData=x}"],
         ["{attribute=userData}", "{instanceId=i-1}"]),
    ]

    def test_finds_the_parameter(self):
        for name, value, hits, misses in self.CASES:
            regex = request_parameter_regex(name, value)
            for text in hits + misses:
                with self.subTest(name=name, text=text):
                    self.assertEqual(bool(re.fullmatch(regex, text)), text in hits, regex)


if __name__ == "__main__":
    unittest.main()
