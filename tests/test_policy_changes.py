"""Regression tests using synthetic, decoded Android manifests."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from audit import compare_manifests

ROOT = Path(__file__).resolve().parents[1]


def xml(body="", attrs=""):
    return ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
            'package="org.example.app">'
            f'<application {attrs}>{body}</application></manifest>')


def provider(grants="", rules="", exported="false"):
    return xml(f'<provider android:name=".Files" android:authorities="org.example.files" '
               f'android:exported="{exported}" {grants}>{rules}</provider>')


def alias(target, permission=""):
    return xml('<activity android:name=".A" android:exported="false"/>'
               '<activity android:name=".B" android:exported="false"/>'
               f'<activity-alias android:name=".Shortcut" android:targetActivity="{target}" '
               f'android:exported="true" {permission}/>', 'android:permission="org.example.OPEN"')


GRANT = 'android:grantUriPermissions="true"'
PATH = '<grant-uri-permission android:pathPrefix="/public/"/>'


class PolicyChanges(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.a, self.b = (Path(tmp.name) / name for name in ("old.xml", "new.xml"))

    def compare(self, old, new):
        self.a.write_text(old, encoding="utf-8")
        self.b.write_text(new, encoding="utf-8")
        return compare_manifests(self.a, self.b)

    def codes(self, old, new):
        return [f["code"] for f in self.compare(old, new)["findings"]]

    def test_private_grant_change(self):
        self.assertEqual(self.codes(provider(), provider(GRANT)), ["PROVIDER_URI_GRANTS_CHANGED"])

    def test_private_path_change(self):
        self.assertEqual(self.codes(provider(), provider(rules=PATH)), ["PROVIDER_PATH_RULES_CHANGED"])

    def test_new_private_provider_with_grants(self):
        for doc in (provider(GRANT), provider(rules=PATH), provider('android:grantUriPermissions="@bool/share"')):
            with self.subTest(doc=doc):
                self.assertIn("NEW_PROVIDER_URI_GRANTS", self.codes(xml(), doc))

    def test_new_private_provider_without_grants(self):
        self.assertEqual(self.codes(xml(), provider('android:grantUriPermissions="false"')), [])

    def test_exported_path_change_once(self):
        self.assertEqual(self.codes(provider(exported="true"), provider(rules=PATH, exported="true")),
                         ["PROVIDER_PATH_RULES_CHANGED"])

    def test_alias_retargeted(self):
        self.assertEqual(self.codes(alias(".A"), alias(".B")), ["ALIAS_TARGET_CHANGED"])

    def test_alias_normalization(self):
        self.assertEqual(self.compare(alias(".A"), alias("org.example.app.A"))["component_changes"], [])

    def test_alias_permission_removal(self):
        self.assertIn("COMPONENT_GUARD_CHANGED",
                      self.codes(alias(".A", 'android:permission="org.example.OPEN"'), alias(".A")))

    def test_config_reference(self):
        old = xml(attrs='android:networkSecurityConfig="@xml/network"')
        for new in (xml(), xml(attrs='android:networkSecurityConfig="@xml/other"')):
            report = self.compare(old, new)
            self.assertEqual(report["findings"][0]["code"], "NETWORK_CONFIG_CHANGED")
            self.assertEqual(report["application_flag_changes"]["networkSecurityConfig"]["before"], "@xml/network")

    def test_sharing_example(self):
        examples = ROOT / "examples"
        report = compare_manifests(examples / "sharing-before.xml", examples / "sharing-after.xml")
        self.assertEqual([item["code"] for item in report["findings"]], ["PROVIDER_URI_GRANTS_CHANGED"])
        change, = report["component_changes"]
        self.assertEqual(change["before"]["grantUriPermissions"], "false")
        self.assertEqual(change["after"]["grantUriPermissions"], "true")

    def test_unresolved_alias_target(self):
        with self.assertRaisesRegex(ValueError, "targetActivity"):
            self.compare(alias(".A"), alias("${target}"))

    def test_unchanged_grants(self):
        doc = provider(GRANT, PATH)
        self.assertEqual(self.codes(doc, doc), [])

    def test_demo_report_exact(self):
        examples = ROOT / "examples"
        report = compare_manifests(examples / "baseline.xml", examples / "candidate.xml")
        self.assertEqual(report, json.loads((examples / "demo-report.json").read_text(encoding="utf-8")))

    def test_cli_exit_and_json(self):
        for candidate, expected in [(provider(), 0), (provider(GRANT), 1), ("<broken", 2)]:
            with self.subTest(expected=expected):
                self.a.write_text(provider(), encoding="utf-8")
                self.b.write_text(candidate, encoding="utf-8")
                proc = subprocess.run([sys.executable, str(ROOT / "audit.py"), "--fail-on-findings",
                                       "release-diff", str(self.a), str(self.b)], capture_output=True, text=True)
                self.assertEqual(proc.returncode, expected)
                if expected == 2:
                    self.assertIn("error", json.loads(proc.stderr))
                    self.assertEqual(proc.stdout, "")
                else:
                    self.assertEqual(bool(json.loads(proc.stdout)["findings"]), bool(expected))
                    self.assertEqual(proc.stderr, "")
