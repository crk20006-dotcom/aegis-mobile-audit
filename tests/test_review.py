import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import audit
import review

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "demo-report.json"


def parse(data):
    return review.read_report(io.BytesIO(json.dumps(data).encode()))


def cli(*args, data=b""):
    return subprocess.run([sys.executable, str(ROOT / "review.py"), *args], input=data, capture_output=True)


class ReviewTests(unittest.TestCase):
    def test_example_is_reproducible(self):
        actual = cli(EXAMPLE)
        self.assertEqual(actual.returncode, 0)
        self.assertEqual(actual.stdout.decode(), EXAMPLE.with_name("review.md").read_text(encoding="utf-8"))

    def test_known_rules_grouped_without_evidence(self):
        item = {"code": "USERINFO", "detail": "sensitive"}
        report = parse({"kind": "url", "host": "internal.example", "findings": [item, item]})
        md = review.checklist(report)
        self.assertIn("`USERINFO` (2)", md)
        self.assertNotIn("sensitive", md)
        self.assertNotIn("internal.example", md)

    def test_unknown_codes_cannot_insert_markdown(self):
        md = review.checklist(parse({"kind": "manifest", "findings": [
            {"code": "PRIVATE_NAME", "detail": "a"}, {"code": "@someone", "detail": "b"}]}))
        self.assertIn("`OTHER` (2)", md)
        self.assertNotIn("@someone", md)
        self.assertNotIn("PRIVATE_NAME", md)

    def test_private_text_escaped_in_both_fields(self):
        result = review.private_html(parse({"kind": "apk", "findings": [
            {"code": "<img>", "detail": "</p><script>test</script>\u202efoo"}]}))
        self.assertNotIn("<script>", result)
        self.assertNotIn("<img>", result)
        self.assertIn("&lt;script&gt;", result)
        self.assertNotIn("\u202e", result)
        self.assertIn("default-src 'none'", result)

    def test_empty_findings(self):
        report = parse(audit.inspect_url("https://example.org/"))
        for render in (review.checklist, review.private_html):
            self.assertIn("No findings", render(report))

    def test_reject_invalid_reports(self):
        for obj in [None, [], {}, {"kind": [], "findings": []}, {"kind": "bad", "findings": []},
                    {"kind": "manifest"}, {"kind": "url", "findings": [1]},
                    {"kind": "apk", "findings": [{"code": "a", "detail": ""}]}]:
            with self.subTest(obj=obj), self.assertRaises(ValueError):
                parse(obj)

    def test_duplicate_keys(self):
        with self.assertRaises(ValueError):
            review.read_report(io.BytesIO(b'{"kind":"url","findings":[1],"findings":[]}'))

    def test_bounded_reads(self):
        with self.assertRaises(ValueError):
            review.read_report(io.BytesIO(b" " * (review.MAX_BYTES + 1)))
        with self.assertRaises(ValueError):
            parse({"kind": "url", "findings": [{"code": "a", "detail": "b"}] * (review.MAX_ITEMS + 1)})

    def test_cli_pipeline(self):
        for encoding in ("utf-8", "utf-16"):
            result = cli("-", "--private-html", data=EXAMPLE.read_text(encoding="utf-8").encode(encoding))
            self.assertEqual(result.returncode, 0)
            self.assertIn(b"org.example.notes.SyncService", result.stdout)
            self.assertEqual(result.stdout.count(b'type="checkbox"'), 3)

    def test_no_output_on_input_errors(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "review.md"
            result = cli("-", "-o", path, data=b"secret-data")
            self.assertEqual(result.returncode, 2)
            self.assertNotIn(b"secret-data", result.stderr)
            self.assertFalse(path.exists())

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "output.md"
            self.assertEqual(cli(EXAMPLE, "-o", path).returncode, 0)
            previous = path.read_bytes()
            self.assertEqual(cli(EXAMPLE, "--private-html", "-o", path).returncode, 2)
            self.assertEqual(path.read_bytes(), previous)


class URLRegressionTests(unittest.TestCase):
    def test_port_depends_on_scheme(self):
        for scheme, port, expected in [("http", 80, False), ("https", 443, False),
                                       ("https", 80, True), ("http", 443, True)]:
            report = audit.inspect_url(f"{scheme}://example.org:{port}/")
            self.assertEqual("NONSTANDARD_PORT" in {f["code"] for f in report["findings"]}, expected)

    def test_invalid_authority_never_echoes_user_input(self):
        for url in ("https://[private-example]/", "https://a:private-example@ex：ample.org/"):
            result = subprocess.run([sys.executable, str(ROOT / "audit.py"), "url", url], capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn(b"private-example", result.stderr)
            self.assertEqual(result.stdout, b"")
