import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from audit import compare_manifests, inspect_url, main, manifest_snapshot

NS = 'xmlns:android="http://schemas.android.com/apk/res/android"'
EXAMPLES = Path(__file__).resolve().parents[1] / "examples"

def codes(report):
    return {item["code"] for item in report["findings"]}

def manifest(app="", permissions="", sdk="", package="org.example.app", attrs=""):
    return f'<manifest {NS} package="{package}">{sdk}{permissions}<application {attrs}>{app}</application></manifest>'

class ReleaseDiffTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def pair(self, baseline, candidate):
        a, b = self.root / "old.xml", self.root / "new.xml"
        a.write_text(baseline, encoding="utf-8")
        b.write_text(candidate, encoding="utf-8")
        return a, b

    def compare(self, baseline, candidate):
        return compare_manifests(*self.pair(baseline, candidate))

    def test_documented_demo(self):
        r = compare_manifests(EXAMPLES / "baseline.xml", EXAMPLES / "candidate.xml")
        self.assertEqual(codes(r), {"NEW_SENSITIVE_PERMISSION", "COMPONENT_NEWLY_EXPORTED", "APPLICATION_FLAG_CHANGED"})
        self.assertEqual(r["added_permissions"], ["android.permission.RECORD_AUDIO"])

    def test_equal_no_findings(self):
        a = manifest(app='<activity android:name=".Main" android:exported="true"/>')
        r = self.compare(a, a)
        self.assertEqual(r["findings"], [])
        self.assertEqual(r["component_changes"], [])

    def test_relative_names_normalized(self):
        a = manifest(app='<activity android:name=".Main" android:exported="false"/>')
        b = manifest(app='<activity android:name="org.example.app.Main" android:exported="false"/>')
        self.assertEqual(self.compare(a,b)["component_changes"], [])

    def test_permission_removed(self):
        a = manifest(permissions='<uses-permission android:name="android.permission.RECORD_AUDIO"/>')
        r = self.compare(a, manifest())
        self.assertEqual(r["removed_permissions"], ["android.permission.RECORD_AUDIO"])
        self.assertEqual(r["findings"], [])

    def test_custom_permission_added(self):
        r = self.compare(manifest(), manifest(permissions='<uses-permission android:name="org.example.CUSTOM"/>'))
        self.assertEqual(codes(r), {"NEW_PERMISSION"})

    def test_max_sdk_changed(self):
        a = manifest(permissions='<uses-permission android:name="android.permission.READ_SMS" android:maxSdkVersion="28"/>')
        b = manifest(permissions='<uses-permission android:name="android.permission.READ_SMS"/>')
        r = self.compare(a,b)
        self.assertEqual(codes(r), {"PERMISSION_DECLARATION_CHANGED"})
        self.assertEqual(r["added_permissions"], [])
        self.assertIsNone(r["added_permission_declarations"][0]["max_sdk"])

    def test_sdk23_alias(self):
        a = manifest(permissions='<uses-permission-sdk-m android:name="android.permission.CAMERA"/>')
        b = manifest(permissions='<uses-permission-sdk-23 android:name="android.permission.CAMERA"/>')
        self.assertEqual(self.compare(a,b)["findings"], [])

    def test_new_exported(self):
        self.assertEqual(codes(self.compare(manifest(), manifest(app='<service android:name=".S" android:exported="true"/>'))), {"NEW_EXPORTED_COMPONENT"})

    def test_new_not_exported(self):
        self.assertEqual(self.compare(manifest(), manifest(app='<service android:name=".S" android:exported="false"/>'))["findings"], [])

    def test_new_unresolved(self):
        self.assertEqual(codes(self.compare(manifest(), manifest(app='<service android:name=".S"/>'))), {"NEW_COMPONENT_VISIBILITY_UNRESOLVED"})

    def test_exported_to_unspecified(self):
        a = manifest(app='<service android:name=".S" android:exported="true"/>')
        b = manifest(app='<service android:name=".S"/>')
        self.assertEqual(codes(self.compare(a,b)), {"COMPONENT_VISIBILITY_UNRESOLVED"})

    def test_inherited_guard_removed(self):
        a = manifest(app='<service android:name=".S" android:exported="true"/>', attrs='android:permission="org.example.GUARD"')
        b = manifest(app='<service android:name=".S" android:exported="true"/>')
        self.assertEqual(codes(self.compare(a,b)), {"APP_PERMISSION_CHANGED", "COMPONENT_GUARD_CHANGED"})

    def test_provider_read_guard_changed(self):
        a = manifest(app='<provider android:name=".P" android:exported="true" android:readPermission="org.example.READ"/>')
        b = manifest(app='<provider android:name=".P" android:exported="true"/>')
        self.assertEqual(codes(self.compare(a,b)), {"COMPONENT_GUARD_CHANGED"})

    def test_new_intent_filter_count(self):
        a = manifest(app='<activity android:name=".Main" android:exported="true"/>')
        b = manifest(app='<activity android:name=".Main" android:exported="true"><intent-filter/></activity>')
        self.assertEqual(codes(self.compare(a,b)), {"INTENT_FILTER_COUNT_CHANGED"})

    def test_intent_filter_content_changed(self):
        a = manifest(app='<activity android:name=".Main" android:exported="true"><intent-filter><data android:scheme="https"/></intent-filter></activity>')
        b = manifest(app='<activity android:name=".Main" android:exported="true"><intent-filter><data android:scheme="http"/></intent-filter></activity>')
        self.assertEqual(codes(self.compare(a,b)), {"INTENT_FILTER_CONTENT_CHANGED"})

    def test_order_independent_fingerprint(self):
        a = manifest(app='<activity android:name=".Main" android:exported="true"><intent-filter><action android:name="example.ACTION"/><data android:scheme="https" android:host="example.org"/></intent-filter></activity>')
        b = manifest(app='<activity android:exported="true" android:name=".Main"><intent-filter><data android:host="example.org" android:scheme="https"/><action android:name="example.ACTION"/></intent-filter></activity>')
        self.assertEqual(self.compare(a,b)["component_changes"], [])

    def test_provider_path_rules_changed(self):
        a = manifest(app='<provider android:name=".Provider" android:exported="true"><path-permission android:path="/example" android:readPermission="example.PERMISSION"/></provider>')
        b = manifest(app='<provider android:name=".Provider" android:exported="true"/>')
        self.assertEqual(codes(self.compare(a,b)), {"PROVIDER_PATH_RULES_CHANGED"})

    def test_sdk_change(self):
        a = manifest(sdk='<uses-sdk android:targetSdkVersion="34"/>')
        b = manifest(sdk='<uses-sdk android:targetSdkVersion="35"/>')
        self.assertEqual(codes(self.compare(a,b)), {"SDK_DECLARATION_CHANGED"})

    def test_package_mismatch(self):
        with self.assertRaises(ValueError):
            self.compare(manifest(), manifest(package="org.example.other"))

    def test_duplicate_component(self):
        p, _ = self.pair(manifest(app='<service android:name=".S"/><service android:name="org.example.app.S"/>'), manifest())
        with self.assertRaises(ValueError):
            manifest_snapshot(p)

    def test_unresolved_component(self):
        p, _ = self.pair(manifest(app='<service android:name="${serviceClass}"/>'), manifest())
        with self.assertRaises(ValueError):
            manifest_snapshot(p)

    def test_missing_app(self):
        p, _ = self.pair(f'<manifest {NS} package="org.example.app"/>', manifest())
        with self.assertRaises(ValueError):
            manifest_snapshot(p)

    def test_removed_component_recorded(self):
        a = manifest(app='<service android:name=".S" android:exported="false"/>')
        self.assertEqual(self.compare(a,manifest())["removed_components"], ["service:org.example.app.S"])

    def test_cli_gate(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            status = main(["--fail-on-findings", "release-diff", str(EXAMPLES/"baseline.xml"), str(EXAMPLES/"candidate.xml")])
        self.assertEqual(status,1)
        self.assertEqual(json.loads(out.getvalue())["kind"], "release-diff")

    def test_numeric_url(self):
        self.assertIn("AMBIGUOUS_NUMERIC_HOST", codes(inspect_url("https://2130706433")))

    def test_idna_mapping(self):
        self.assertIn("IDN", codes(inspect_url("https://ｅxample.org")))

if __name__ == "__main__":
    unittest.main()
