"""Local, read-only mobile security triage helpers."""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

VERSION = "0.4.0"
ANDROID = "{http://schemas.android.com/apk/res/android}"
MAX_XML = 2 * 1024 * 1024
MAX_APK = 512 * 1024 * 1024
MAX_ENTRIES = 100000

PERMISSION_NOTES = {
    "READ_SMS": "Can read SMS messages if granted.",
    "RECEIVE_SMS": "Can receive SMS broadcasts if granted.",
    "SEND_SMS": "Can send SMS if granted; charges may apply.",
    "READ_CONTACTS": "Can read contacts if granted.",
    "READ_CALL_LOG": "Can read call history if granted.",
    "RECORD_AUDIO": "Can access the microphone if granted.",
    "CAMERA": "Can access the camera if granted.",
    "ACCESS_FINE_LOCATION": "Can request precise location.",
    "ACCESS_BACKGROUND_LOCATION": "Can request location in the background.",
    "SYSTEM_ALERT_WINDOW": "Can request permission to draw over other apps.",
    "REQUEST_INSTALL_PACKAGES": "Can request installation of other packages.",
    "MANAGE_EXTERNAL_STORAGE": "Can request broad shared-storage access.",
    "QUERY_ALL_PACKAGES": "Can request broad visibility into installed apps.",
    "READ_PHONE_STATE": "Can request access to phone state information.",
    "WRITE_SETTINGS": "Can request modification of some system settings.",
}

def finding(code: str, detail: str) -> dict:
    return {"code": code, "detail": detail}

def inspect_url(value: str) -> dict:
    """Assess URL syntax and visible warning indicators without visiting it."""
    if not value or len(value) > 8192 or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("URL must be nonempty, at most 8192 characters and contain no whitespace or control characters.")
    if "\\" in value:
        raise ValueError("Backslashes are not accepted in URLs.")
    try:
        parsed = urlsplit(value)
    except ValueError:
        # urllib errors can echo the entire authority, including credentials.
        raise ValueError("Invalid URL authority.") from None
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("Provide an absolute HTTP or HTTPS URL.")
    try:
        port = parsed.port
        host = parsed.hostname.encode("idna").decode("ascii").rstrip(".").lower()
    except (UnicodeError, ValueError) as exc:
        raise ValueError("Invalid hostname or port.") from exc
    if not host:
        raise ValueError("Missing hostname.")
    notes = []
    if parsed.scheme.lower() == "http":
        notes.append(finding("UNENCRYPTED_HTTP", "HTTP does not encrypt the connection."))
    if parsed.username is not None or parsed.password is not None:
        notes.append(finding("USERINFO", "Credentials or misleading user information appear before the host."))
    try:
        ipaddress.ip_address(host)
    except ValueError:
        labels = host.split(".")
        if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels) or len(host) > 253:
            raise ValueError("Invalid hostname syntax.")
        if not parsed.hostname.isascii() or any(label.startswith("xn--") for label in labels):
            notes.append(finding("IDN", "Internationalized hostname; check the spelling carefully."))
        if re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}", host):
            notes.append(finding("AMBIGUOUS_NUMERIC_HOST", "Numeric hostname notation may be interpreted as an IP address by some clients. Verify the destination."))
        if len(labels) > 5:
            notes.append(finding("MANY_LABELS", "Hostname has many labels; verify the actual destination."))
    else:
        notes.append(finding("IP_LITERAL", "The host is an IP address rather than a domain name."))
    if port is not None and port != (443 if parsed.scheme == "https" else 80):
        notes.append(finding("NONSTANDARD_PORT", "The explicit port differs from the default for this scheme."))
    return {"kind": "url", "host": host, "scheme": parsed.scheme.lower(), "findings": notes,
            "limitations": "Syntax-only indicators; no network request, reputation check, redirects or malware detection. No flags does not mean safe."}

def read_manifest(path: Path) -> ET.Element:
    """Parse a bounded, decoded UTF-8 Android manifest."""
    with path.open("rb") as handle:
        raw = handle.read(MAX_XML + 1)
    if len(raw) > MAX_XML:
        raise ValueError("Manifest exceeds the 2 MiB input limit.")
    # Android's binary manifest format is intentionally not supported.
    # Restrict input to UTF-8 and forbid DTD/entity declarations.
    try:
        xml = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("A decoded UTF-8 XML manifest is required.") from exc
    if re.search(r"<!\s*(DOCTYPE|ENTITY)\b", xml, flags=re.IGNORECASE):
        raise ValueError("DTD and entity declarations are not supported.")
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise ValueError("Invalid XML; supply a decoded text AndroidManifest.xml.") from exc
    if root.tag != "manifest":
        raise ValueError("Expected an Android manifest root element.")
    return root

def inspect_manifest(path: Path) -> dict:
    """Inspect a user-supplied decoded AndroidManifest.xml."""
    root = read_manifest(path)
    permissions = sorted({node.get(ANDROID + "name") for node in root
                          if node.tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m")
                          and node.get(ANDROID + "name")})
    notes = []
    for permission in permissions:
        if permission.startswith("android.permission."):
            short = permission.removeprefix("android.permission.")
            if short in PERMISSION_NOTES:
                notes.append(finding("SENSITIVE_PERMISSION", f"{permission}: {PERMISSION_NOTES[short]}"))
    app = root.find("application")
    if app is not None:
        for attr, code, detail in (
            ("debuggable", "DEBUGGABLE", "Application explicitly declares debugging enabled."),
            ("usesCleartextTraffic", "CLEARTEXT_ALLOWED", "Application explicitly declares cleartext traffic allowed; effective policy can vary."),
            ("allowBackup", "BACKUP_ALLOWED", "Application explicitly allows backup; inspect effective data extraction rules."),
        ):
            if app.get(ANDROID + attr) == "true":
                notes.append(finding(code, detail))
        for component in app:
            if component.tag in ("activity", "activity-alias", "service", "receiver", "provider"):
                if component.get(ANDROID + "exported") == "true":
                    name = component.get(ANDROID + "name", "(unnamed)")
                    notes.append(finding("EXPORTED_COMPONENT", f"Explicitly exported {component.tag}: {name}. Review access controls."))
    return {"kind": "manifest", "package": root.get("package"), "permissions": permissions,
            "findings": notes,
            "limitations": "Only explicit declarations in decoded XML are inspected. No merged manifest, target SDK defaults, runtime grants, network configuration, or code analysis."}

COMPONENT_TYPES = frozenset(("activity", "activity-alias", "service", "receiver", "provider"))
APP_FLAGS = ("debuggable", "usesCleartextTraffic", "allowBackup", "networkSecurityConfig")

def qualify_component(package: str, name: str) -> str:
    """Normalize relative Android class names for stable build comparisons."""
    if name.startswith("."):
        return package + name
    if "." not in name:
        return package + "." + name
    return name

def element_digest(node: ET.Element, depth: int = 0) -> str:
    """Fingerprint declarations while ignoring attribute/child order and whitespace."""
    if depth > 32:
        raise ValueError("Manifest declaration nesting exceeds the review limit.")
    data = [node.tag, sorted(node.attrib.items()), (node.text or "").strip(),
            sorted(element_digest(child, depth + 1) for child in node)]
    return hashlib.sha256(json.dumps(data, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()

def declaration_digest(nodes: list[ET.Element]) -> str:
    return hashlib.sha256(json.dumps(sorted(element_digest(node) for node in nodes),
                                     separators=(",", ":")).encode()).hexdigest()

def manifest_snapshot(path: Path) -> dict:
    """Record explicit declarations for release-to-release review."""
    root = read_manifest(path)
    package = root.get("package")
    if not package or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)+", package):
        raise ValueError("A resolved package name is required for release comparison.")
    uses = set()
    for node in root:
        if node.tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
            name = node.get(ANDROID + "name")
            if not name:
                raise ValueError("A uses-permission declaration is missing android:name.")
            # Retain SDK constraints and flags rather than conflating them.
            uses.add((name, "sdk-23" if node.tag in ("uses-permission-sdk-23", "uses-permission-sdk-m") else "all",
                      node.get(ANDROID + "maxSdkVersion", ""), node.get(ANDROID + "usesPermissionFlags", "")))
    apps = root.findall("application")
    if len(apps) != 1:
        raise ValueError("Release comparison requires exactly one application element.")
    app = apps[0]
    components = {}
    for node in app:
        if node.tag not in COMPONENT_TYPES:
            continue
        name = node.get(ANDROID + "name")
        if not name:
            raise ValueError("A component is missing android:name.")
        if "{" in name or "}" in name or name.startswith("@"):
            raise ValueError("Resolve component name placeholders before comparing manifests.")
        key = node.tag + ":" + qualify_component(package, name)
        if key in components:
            raise ValueError("Duplicate component declaration: " + key)
        explicit_permission = node.get(ANDROID + "permission")
        # Preserve the alias's own declaration separately from app defaults.
        inherited_permission = None if node.tag == "activity-alias" else app.get(ANDROID + "permission")
        general_permission = explicit_permission if explicit_permission is not None else inherited_permission
        components[key] = {
            "exported": node.get(ANDROID + "exported", "unspecified"),
            "enabled": node.get(ANDROID + "enabled", "unspecified"),
            "permission": general_permission,
            "readPermission": node.get(ANDROID + "readPermission", general_permission) if node.tag == "provider" else None,
            "writePermission": node.get(ANDROID + "writePermission", general_permission) if node.tag == "provider" else None,
            "intent_filter_count": len(node.findall("intent-filter")),
            "intent_filters_sha256": declaration_digest(node.findall("intent-filter")),
            "provider_rules_sha256": declaration_digest(node.findall("path-permission") + node.findall("grant-uri-permission"))
                if node.tag == "provider" else None,
        }
        if node.tag == "provider":
            components[key]["grantUriPermissions"] = node.get(ANDROID + "grantUriPermissions", "false")
            components[key]["uri_grant_count"] = len(node.findall("grant-uri-permission"))
        elif node.tag == "activity-alias":
            target = node.get(ANDROID + "targetActivity")
            if not target or "{" in target or "}" in target or target.startswith("@"):
                raise ValueError("An activity alias requires a resolved android:targetActivity.")
            components[key]["targetActivity"] = qualify_component(package, target)
    sdk = root.find("uses-sdk")
    return {
        "package": package,
        "permissions": sorted(uses),
        "components": components,
        "application_flags": {flag: app.get(ANDROID + flag, "unspecified") for flag in APP_FLAGS},
        "application_permission": app.get(ANDROID + "permission"),
        "sdk": {attr: sdk.get(ANDROID + attr, "unspecified") if sdk is not None else "unspecified"
                for attr in ("minSdkVersion", "targetSdkVersion")},
    }

def permission_label(declaration: tuple) -> dict:
    name, scope, max_sdk, flags = declaration
    return {"name": name, "scope": scope, "max_sdk": max_sdk or None, "flags": flags or None}

def compare_manifests(previous: Path, candidate: Path) -> dict:
    """Compare two decoded build manifests and surface access expansion."""
    old, new = manifest_snapshot(previous), manifest_snapshot(candidate)
    if old["package"] != new["package"]:
        raise ValueError("Manifests belong to different packages; compare like-for-like releases.")
    old_uses, new_uses = set(old["permissions"]), set(new["permissions"])
    old_names = {item[0] for item in old_uses}
    new_names = {item[0] for item in new_uses}
    added_names = sorted(new_names - old_names)
    removed_names = sorted(old_names - new_names)
    notes = []
    for name in added_names:
        sensitive = name.startswith("android.permission.") and name.removeprefix("android.permission.") in PERMISSION_NOTES
        notes.append(finding("NEW_SENSITIVE_PERMISSION" if sensitive else "NEW_PERMISSION",
                             f"New permission declaration: {name}. Review necessity and user impact."))
    old_groups, new_groups = defaultdict(set), defaultdict(set)
    for item in old_uses:
        old_groups[item[0]].add(item)
    for item in new_uses:
        new_groups[item[0]].add(item)
    for name in sorted(old_names & new_names):
        if old_groups[name] != new_groups[name]:
            notes.append(finding("PERMISSION_DECLARATION_CHANGED", f"Permission constraints or flags changed: {name}. Review effective scope."))
    before_components, after_components = old["components"], new["components"]
    changed_components = []
    for key in sorted(after_components):
        cur = after_components[key]
        prev = before_components.get(key)
        if prev != cur:
            changed_components.append({"component": key, "before": prev, "after": cur})
        # URI grants can cross app boundaries even for non-exported providers.
        if "grantUriPermissions" in cur:
            if prev is None:
                if cur["grantUriPermissions"] != "false" or cur["uri_grant_count"]:
                    notes.append(finding("NEW_PROVIDER_URI_GRANTS",
                                         f"{key}: check which files the new provider can share temporarily."))
            else:
                if cur["grantUriPermissions"] != prev["grantUriPermissions"]:
                    notes.append(finding("PROVIDER_URI_GRANTS_CHANGED",
                                         f"{key}: review the scope of temporary URI grants."))
                if cur["provider_rules_sha256"] != prev["provider_rules_sha256"]:
                    notes.append(finding("PROVIDER_PATH_RULES_CHANGED",
                                         f"Provider path permission or URI grant declarations changed for {key}."))
        if prev is None:
            if cur["exported"] == "true":
                notes.append(finding("NEW_EXPORTED_COMPONENT", f"New explicitly exported component: {key}. Review caller authorization."))
            elif cur["exported"] != "false":
                notes.append(finding("NEW_COMPONENT_VISIBILITY_UNRESOLVED", f"New component needs an explicit, resolved visibility review: {key}."))
            continue
        if cur["exported"] == "true" and prev["exported"] != "true":
            notes.append(finding("COMPONENT_NEWLY_EXPORTED", f"Component is now explicitly exported: {key}."))
        elif prev["exported"] != cur["exported"] and cur["exported"] not in ("true", "false"):
            notes.append(finding("COMPONENT_VISIBILITY_UNRESOLVED", f"Component visibility changed to an unresolved value: {key}."))
        if cur["exported"] != "false":
            if cur.get("targetActivity") != prev.get("targetActivity"):
                notes.append(finding("ALIAS_TARGET_CHANGED",
                                     f"{key}: confirm callers should reach the new target activity."))
            for guard in ("permission", "readPermission", "writePermission"):
                if prev[guard] != cur[guard]:
                    notes.append(finding("COMPONENT_GUARD_CHANGED", f"{key}: {guard} changed; review whether caller restrictions are weaker."))
            if prev["enabled"] != cur["enabled"]:
                notes.append(finding("COMPONENT_ENABLED_CHANGED", f"Explicit enabled setting changed: {key}."))
            if cur["intent_filter_count"] != prev["intent_filter_count"]:
                notes.append(finding("INTENT_FILTER_COUNT_CHANGED", f"Intent-filter count changed for {key}; inspect the full declarations."))
            elif cur["intent_filters_sha256"] != prev["intent_filters_sha256"]:
                notes.append(finding("INTENT_FILTER_CONTENT_CHANGED", f"Intent-filter declarations changed for {key}; review exposed actions and data."))

    flags = {}
    for key in APP_FLAGS:
        prev, cur = old["application_flags"][key], new["application_flags"][key]
        if prev != cur:
            flags[key] = {"before": prev, "after": cur}
            if key == "networkSecurityConfig":
                notes.append(finding("NETWORK_CONFIG_CHANGED",
                                     "Network policy reference changed. Inspect the XML in both builds."))
            elif cur != "false":
                notes.append(finding("APPLICATION_FLAG_CHANGED", f"{key} changed from {prev} to {cur}; inspect effective behavior."))
    sdk_changed = old["sdk"] != new["sdk"]
    if sdk_changed:
        notes.append(finding("SDK_DECLARATION_CHANGED", "SDK declarations changed; Android defaults and runtime restrictions may differ."))
    if old["application_permission"] != new["application_permission"]:
        notes.append(finding("APP_PERMISSION_CHANGED", "Application-level permission declaration changed; review inherited access guards."))
    return {
        "kind": "release-diff",
        "package": new["package"],
        "added_permissions": added_names,
        "removed_permissions": removed_names,
        "added_permission_declarations": [permission_label(v) for v in sorted(new_uses - old_uses)],
        "removed_permission_declarations": [permission_label(v) for v in sorted(old_uses - new_uses)],
        "component_changes": changed_components,
        "removed_components": sorted(set(before_components) - set(after_components)),
        "application_flag_changes": flags,
        "sdk_before": old["sdk"],
        "sdk_after": new["sdk"],
        "findings": notes,
        "limitations": "Declaration comparison only; not a complete semantic or exploitability analysis. Intent-filter and provider path declarations are fingerprinted, not semantically evaluated. Resource resolution, code changes, runtime grants and Android defaults are not modeled. Compare merged release manifests.",
    }

def inspect_apk(path: Path) -> dict:
    """Hash an APK and review ZIP metadata without extracting or executing it."""
    if path.stat().st_size > MAX_APK:
        raise ValueError("APK exceeds the 512 MiB input limit.")
    digest = hashlib.sha256()
    count = 0
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            count += len(chunk)
            if count > MAX_APK:
                raise ValueError("APK exceeds the 512 MiB input limit.")
            digest.update(chunk)
        handle.seek(0)
        with zipfile.ZipFile(handle) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ENTRIES:
                raise ValueError("APK exceeds the entry count limit.")
            names = Counter(entry.filename for entry in entries)
            findings = []
            if "AndroidManifest.xml" not in names:
                findings.append(finding("MISSING_MANIFEST", "Archive lacks the expected root manifest entry."))
            if not any(re.fullmatch(r"classes(?:[0-9]+)?\.dex", name) for name in names):
                findings.append(finding("NO_ROOT_DEX", "No root classes*.dex entry was found; this may be legitimate for some split APKs."))
            duplicates = sum(1 for n in names.values() if n > 1)
            if duplicates:
                findings.append(finding("DUPLICATE_ENTRIES", f"{duplicates} duplicate archive entry names; review parser consistency."))
            unsafe = sum(1 for name in names if name.startswith(("/", "\\")) or ".." in name.replace("\\", "/").split("/") or re.match(r"^[A-Za-z]:", name))
            if unsafe:
                findings.append(finding("SUSPICIOUS_PATHS", f"{unsafe} archive names resemble unsafe extraction paths."))
            inflated = sum(entry.file_size for entry in entries)
            compressed = sum(entry.compress_size for entry in entries)
            if inflated > 1024**3 or (inflated > 10*1024**2 and inflated > 100 * max(compressed, 1)):
                findings.append(finding("LARGE_EXPANSION", "Declared uncompressed size or compression ratio is unusually large."))
    return {"kind": "apk", "size_bytes": count, "sha256": digest.hexdigest(),
            "entry_count": len(entries), "declared_uncompressed_bytes": inflated, "findings": findings,
            "limitations": "ZIP metadata and SHA-256 only. No extraction, binary XML parsing, signature verification, malware detection, or guarantee of integrity."}

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("--fail-on-findings", action="store_true", help="Return exit status 1 if warning indicators are present.")
    subs = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (("url", "Inspect an HTTP(S) URL without visiting it"), ("manifest", "Inspect decoded XML"), ("apk", "Inspect APK archive metadata")):
        sub = subs.add_parser(name, help=help_text)
        sub.add_argument("input")
    diff = subs.add_parser("release-diff", help="Compare two decoded manifests for security-related changes")
    diff.add_argument("previous")
    diff.add_argument("candidate")
    args = parser.parse_args(argv)
    try:
        report = {
            "url": lambda: inspect_url(args.input),
            "manifest": lambda: inspect_manifest(Path(args.input)),
            "apk": lambda: inspect_apk(Path(args.input)),
            "release-diff": lambda: compare_manifests(Path(args.previous), Path(args.candidate)),
        }[args.command]()
    except (ValueError, OSError, zipfile.BadZipFile) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=True), file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, ensure_ascii=True))
    return int(args.fail_on_findings and bool(report["findings"]))

if __name__ == "__main__":
    raise SystemExit(main())
