"""Turn AEGIS JSON into a minimal Markdown checklist or private HTML review."""
from __future__ import annotations

import argparse
import html
import json
import sys
from collections import Counter
from pathlib import Path

KINDS = {"apk": "APK archive", "manifest": "Android manifest",
         "release-diff": "Android release comparison", "url": "URL syntax"}
MAX_BYTES = 4 * 1024 * 1024
MAX_ITEMS = 2000

# Never interpolate input strings into the shareable summary. Even a plausible
# unknown rule ID might contain a private name, link, or Markdown formatting.
GROUPS = {
    "Check the feature, its consent flow and the minimum permissions it needs.": (
        "SENSITIVE_PERMISSION NEW_SENSITIVE_PERMISSION NEW_PERMISSION PERMISSION_DECLARATION_CHANGED"),
    "Confirm who can call the component and what the caller can do.": (
        "EXPORTED_COMPONENT NEW_EXPORTED_COMPONENT COMPONENT_NEWLY_EXPORTED "
        "NEW_COMPONENT_VISIBILITY_UNRESOLVED COMPONENT_VISIBILITY_UNRESOLVED "
        "ALIAS_TARGET_CHANGED COMPONENT_GUARD_CHANGED COMPONENT_ENABLED_CHANGED APP_PERMISSION_CHANGED"),
    "Compare the actions and data handled by the two intent filters.": (
        "INTENT_FILTER_COUNT_CHANGED INTENT_FILTER_CONTENT_CHANGED"),
    "Check shared paths, grant duration and intended recipients.": (
        "NEW_PROVIDER_URI_GRANTS PROVIDER_URI_GRANTS_CHANGED PROVIDER_PATH_RULES_CHANGED"),
    "Check the release configuration and its behavior on supported devices.": (
        "APPLICATION_FLAG_CHANGED NETWORK_CONFIG_CHANGED SDK_DECLARATION_CHANGED "
        "DEBUGGABLE BACKUP_ALLOWED CLEARTEXT_ALLOWED"),
    "Check the destination and scheme against a trusted source before opening.": (
        "UNENCRYPTED_HTTP USERINFO IDN IP_LITERAL MANY_LABELS AMBIGUOUS_NUMERIC_HOST NONSTANDARD_PORT"),
    "Check the build source and archive structure before using this file.": (
        "MISSING_MANIFEST NO_ROOT_DEX DUPLICATE_ENTRIES SUSPICIOUS_PATHS LARGE_EXPANSION"),
}
GUIDE = {code: task for task, codes in GROUPS.items() for code in codes.split()}
GUIDE["OTHER"] = "Review the unrecognized rule in the original local report."


def reject_duplicate(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON key.")
        obj[key] = value
    return obj


def read_report(stream):
    data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("Report exceeds 4 MiB.")
    try:
        # json.loads accepts UTF-8 and UTF-16 BOMs, including PowerShell output.
        report = json.loads(data, object_pairs_hook=reject_duplicate)
    except (ValueError, RecursionError):
        raise ValueError("Expected one valid JSON report with unique keys.") from None
    if not isinstance(report, dict) or not isinstance(report.get("kind"), str) or report["kind"] not in KINDS:
        raise ValueError("Unknown report kind.")
    findings = report.get("findings")
    if not isinstance(findings, list) or len(findings) > MAX_ITEMS:
        raise ValueError("Expected a list of up to 2,000 findings.")
    for item in findings:
        if not isinstance(item, dict) or not all(
                isinstance(item.get(field), str) and item[field].strip() for field in ("code", "detail")):
            raise ValueError("Every finding needs a nonempty code and detail.")
    return report


def rule(item):
    return item["code"] if item["code"] in GUIDE else "OTHER"


def checklist(report):
    counts = Counter(rule(item) for item in report["findings"])
    lines = ["## AEGIS review", "", KINDS[report["kind"]] + " · Findings: " + str(len(report["findings"])), ""]
    for code, count in sorted(counts.items()):
        lines.append(f"- [ ] `{code}` ({count}) — {GUIDE[code]}")
    if not counts:
        lines.append("No findings in this report. Check the analysis scope before drawing conclusions.")
    lines += ["", "Only rule categories and counts are shown. Review the original evidence privately.",
              "A checklist alone cannot establish that a release or link is safe.", ""]
    return "\n".join(lines)


STYLE = """
*{box-sizing:border-box}body{margin:0 auto;padding:5vw 5%;max-width:900px;color:#172c37;
background:#f2f4ef;font:16px/1.5 system-ui,sans-serif}header{border-top:6px solid #005950;
padding:20px 0}h1{font-size:clamp(28px,5vw,46px);line-height:1.15;letter-spacing:-.04em;margin:.5em 0}
b,code{color:#065f55;font:700 13px/1.6 monospace;letter-spacing:.04em}
article{background:white;padding:20px;margin:10px 0;border:1px solid #cdd9d3;
break-inside:avoid;overflow-wrap:anywhere}article p{margin:12px 0}
label{display:flex;gap:.7em;align-items:start}input{width:18px;height:18px;accent-color:#065f55}
small{display:block;margin-top:1.4em}footer{border-top:1px solid #9fb7ad;margin-top:2em;padding-top:1em}
@media print{body{padding:0;background:white}article{padding:12px}}
"""


def visible(text):
    # Expose invisible formatting controls and lone surrogates as literal escapes.
    safe = "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in text)
    return html.escape(safe)


def private_html(report):
    cards = []
    for number, item in enumerate(report["findings"], 1):
        code = rule(item)
        cards.append(f'<article><code>{number:02d} / {visible(item["code"])}</code>'
                     f'<p dir="auto">{visible(item["detail"])}</p>'
                     f'<label><input type="checkbox">{GUIDE[code]}</label></article>')
    body = "\n".join(cards) or "<p>No findings in this report. This cannot establish safety.</p>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AEGIS • Private review</title><style>{STYLE}</style></head>
<body><header><b>AEGIS / PRIVATE REVIEW</b><h1>{KINDS[report['kind']]}</h1>
Findings: {len(cards)} · Treat finding text as untrusted evidence.
<small>Check items as you review them. Print to keep a record. Checks are temporary.</small></header>
<main>{body}</main><footer>Keep this document private. Review the full JSON for context and limitations.
A finding is a prompt for investigation.</footer></body></html>
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", help="AEGIS JSON file or - for standard input")
    parser.add_argument("--private-html", action="store_true", help="Include potentially sensitive finding text")
    parser.add_argument("-o", "--output", type=Path, help="Write a new file, without replacing an existing one")
    args = parser.parse_args(argv)
    try:
        if args.report == "-":
            report = read_report(sys.stdin.buffer)
        else:
            with Path(args.report).open("rb") as source:
                report = read_report(source)
        result = private_html(report) if args.private_html else checklist(report)
        if args.output:
            with args.output.open("x", encoding="utf-8", newline="\n") as dest:
                dest.write(result)
        else:
            sys.stdout.buffer.write(result.encode("utf-8"))
    except FileExistsError:
        parser.error("Output exists. Choose a new filename.")
    except OSError:
        parser.error("Could not read input or write output.")
    except ValueError as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
