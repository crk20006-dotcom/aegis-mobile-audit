import contextlib
import hashlib
import io
import json
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from audit import inspect_url, inspect_manifest, inspect_apk, main

def codes(report):
    return {item["code"] for item in report["findings"]}

class URLTests(unittest.TestCase):
    def test_https(self):
        self.assertEqual(inspect_url("https://example.org/a")["findings"], [])
    def test_http(self):
        self.assertIn("UNENCRYPTED_HTTP", codes(inspect_url("http://example.org")))
    def test_userinfo(self):
        self.assertEqual(inspect_url("https://example.org@other.example/")["host"], "other.example")
        self.assertIn("USERINFO", codes(inspect_url("https://example.org@other.example/")))
    def test_ipv4(self):
        self.assertIn("IP_LITERAL", codes(inspect_url("https://192.0.2.2")))
    def test_ipv6(self):
        self.assertIn("IP_LITERAL", codes(inspect_url("https://[2001:db8::1]/")))
    def test_idn(self):
        self.assertIn("IDN", codes(inspect_url("https://bücher.example")))
    def test_port(self):
        self.assertIn("NONSTANDARD_PORT", codes(inspect_url("https://example.org:8443")))
    def test_many_labels(self):
        self.assertIn("MANY_LABELS", codes(inspect_url("https://a.b.c.d.e.example.org")))
    def test_secret_not_returned(self):
        self.assertNotIn("secret", json.dumps(inspect_url("https://user:secret@example.org/?token=secret")))
    def test_invalid(self):
        for value in ("file:///etc/passwd", "example.org", "https://", "https://example.org:99999",
                      "https://bad..example", "https://a b.example", "https://a.example\\@b.example",
                      "https://example.org/\n", "https://a%.example"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                inspect_url(value)

class FileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
    def manifest(self, body):
        path = self.root / "AndroidManifest.xml"
        path.write_text(body, encoding="utf-8")
        return path
    def apk(self, entries):
        path = self.root / "sample.apk"
        with zipfile.ZipFile(path, "w") as z:
            for name, data in entries:
                z.writestr(name, data)
        return path
    def test_manifest_flags(self):
        path = self.manifest("""<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="example.app">
        <uses-permission android:name="android.permission.RECORD_AUDIO"/>
        <uses-permission-sdk-23 android:name="android.permission.READ_SMS"/>
        <application android:debuggable="true" android:usesCleartextTraffic="true" android:allowBackup="true">
        <service android:name=".Test" android:exported="true"/></application></manifest>""")
        report = inspect_manifest(path)
        self.assertEqual(report["package"], "example.app")
        self.assertEqual(len(report["permissions"]), 2)
        self.assertEqual(codes(report), {"SENSITIVE_PERMISSION","DEBUGGABLE","CLEARTEXT_ALLOWED","BACKUP_ALLOWED","EXPORTED_COMPONENT"})
    def test_manifest_without_flags(self):
        self.assertEqual(inspect_manifest(self.manifest("<manifest><application/></manifest>"))["findings"], [])
    def test_dtd(self):
        with self.assertRaises(ValueError):
            inspect_manifest(self.manifest('<!DOCTYPE manifest [<!ENTITY x "y">]><manifest/>'))
    def test_invalid_xml(self):
        for body in ("<manifest>", "<other/>"):
            with self.assertRaises(ValueError):
                inspect_manifest(self.manifest(body))
    def test_binary_input(self):
        path = self.root / "binary.xml"
        path.write_bytes(b"\x03\x00\x08\x00\xff")
        with self.assertRaises(ValueError):
            inspect_manifest(path)
    def test_oversize_manifest(self):
        path = self.root / "big.xml"
        path.write_bytes(b"a" * (2*1024*1024 + 1))
        with self.assertRaises(ValueError):
            inspect_manifest(path)
    def test_apk_hash(self):
        path = self.apk([("AndroidManifest.xml", b"fixture"), ("classes.dex", b"fixture")])
        report = inspect_apk(path)
        self.assertEqual(report["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(report["entry_count"], 2)
        self.assertEqual(report["findings"], [])
    def test_apk_missing(self):
        self.assertEqual(codes(inspect_apk(self.apk([("note.txt", b"fixture")]))), {"MISSING_MANIFEST", "NO_ROOT_DEX"})
    def test_apk_duplicate_and_path(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            path = self.apk([("AndroidManifest.xml", b"a"), ("AndroidManifest.xml", b"b"),
                             ("classes.dex", b"fixture"), ("../test.txt", b"c")])
        self.assertEqual(codes(inspect_apk(path)), {"DUPLICATE_ENTRIES", "SUSPICIOUS_PATHS"})
        self.assertFalse((self.root.parent / "test.txt").exists())
    def test_corrupt_apk(self):
        path = self.root / "invalid.apk"
        path.write_text("not a zip")
        with self.assertRaises(zipfile.BadZipFile):
            inspect_apk(path)

class CLITests(unittest.TestCase):
    def test_json_output(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["url", "https://example.org"]), 0)
        self.assertEqual(json.loads(out.getvalue())["host"], "example.org")
    def test_strict_exit(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--fail-on-findings", "url", "http://example.org"]), 1)
    def test_error_exit(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["url", "invalid"]), 2)
        self.assertIn("error", json.loads(err.getvalue()))

if __name__ == "__main__":
    unittest.main()
