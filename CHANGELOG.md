# Changelog

## 0.4.0 — 2026-12-30

- Added review.py with a minimal Markdown checklist and printable local HTML.
- Removed raw authority text from URL parser errors and made port checks scheme-specific.

## 0.3.0 — 2026-12-30

- Compare provider grants and path rules even when providers remain private.
- Report alias target changes and preserve explicit alias permissions. Reject missing or unresolved alias targets.
- Track network security configuration references. Resource contents remain outside the comparison.
- Added a sharing example and 14 tests covering policy changes, example output and CLI exit codes.
- Existing CI users may see new review warnings or input errors. See [the review guide](docs/RELEASE_REVIEW.md#policy-changes-in-03).

## 0.2.0 — 2026-12-30 (prepared for first public release)

- Added release-to-release manifest comparison and optional failing CI gate.
- Added permission constraint, component visibility, inherited guard, intent-filter and provider rule comparisons.
- Added numeric-host and Unicode-host review hints.
- Added synthetic baseline and candidate fixtures plus reproducible example report.
- Added 26 regression tests to the original 23; all 49 passed locally on Python 3.12.
- Added Android and OWASP reference mapping and release review guide.
- Configured cross-platform CI; hosted runs remain to be verified after publication.

## 0.1.0 — local prototype, 2026-12-30

- Introduced offline URL, decoded manifest and APK archive metadata commands.
- Tested 23 cases locally.
