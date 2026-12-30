# AEGIS Mobile Audit

**Catch security-sensitive Android build changes before release.**

AEGIS Mobile Audit is a small, local-first, open-source Python toolkit for reviewing Android releases and mobile app artifacts. It gives developers explainable, machine-readable findings without requiring a cloud service, uploading files, or executing an APK.

Current version: **0.4.0** (early development). MIT licensed. Python 3.10+; no third-party runtime dependencies.

## Share a checklist while keeping evidence local

[See the review checklist](examples/review.md) · [Read the source report](examples/demo-report.json) · [Review workflow](docs/REVIEW_REPORTS.md)

Run these commands from the repository root to try the built-in example.

```sh
python review.py examples/demo-report.json
python review.py examples/demo-report.json --private-html -o review.private.html
```

The first command groups three findings into Markdown tasks without copying internal names. The second creates a printable offline checklist with private details. Inspect summaries before sharing, since categories and counts can still be sensitive.

## What makes it useful

The main workflow is **release regression review**: compare the decoded merged manifests of a known release and a candidate build to identify changes that merit a security review.

| Command | What it checks |
|---|---|
| `release-diff` | Added/removed permissions, changed SDK constraints, explicit exported components, access guard declarations, intent-filter and provider-rule changes, application flags and SDK changes |
| `manifest` | Selected sensitive permission declarations, explicit exported components and explicit debugging, cleartext and backup flags |
| `apk` | SHA-256 and ZIP archive metadata, duplicate entries, suspicious paths and declared expansion |
| `url` | Offline URL syntax indicators, such as HTTP, userinfo, internationalized or numeric hostnames, IP addresses and unusual ports |

Every audit command returns JSON with findings and scope limitations. Nothing is uploaded or visited. The toolkit is not a malware scanner, reputation service, or mobile firewall.

## See a release regression in seconds

From the repository directory:

```sh
python audit.py --version
python audit.py release-diff examples/baseline.xml examples/candidate.xml
```

The synthetic candidate intentionally introduces three review signals:

| Synthetic build change | Finding |
|---|---|
| Adds microphone permission | `NEW_SENSITIVE_PERMISSION` |
| Changes an internal service to explicitly exported | `COMPONENT_NEWLY_EXPORTED` |
| Enables debugging | `APPLICATION_FLAG_CHANGED` |

The full generated report is checked in as [examples/demo-report.json](examples/demo-report.json). These examples do not contain real APKs or malicious code.

Use the optional CI gate to stop a build for review:

```sh
python audit.py --fail-on-findings release-diff examples/baseline.xml examples/candidate.xml
```

The demo deliberately returns status 1. Exit codes: 0 = analysis completed, 1 = warning indicators found with the optional gate, 2 = invalid input or read/parse error. A warning is not a verified vulnerability. No warning is not proof of safety.

## Can a private provider share more files after an update?

Both sample builds keep the notes provider private. Only one attribute changes. Run this offline from the repository root.

```sh
python audit.py release-diff examples/sharing-before.xml examples/sharing-after.xml
```

Expect one finding, `PROVIDER_URI_GRANTS_CHANGED`. The candidate enables temporary URI grants. Check which URIs the app actually shares and who can receive them. The manifest alone cannot tell you whether sharing occurred.

[Review the 0.3 rules and their limits](docs/RELEASE_REVIEW.md#policy-changes-in-03). The regression suite checks both examples and the command-line exit codes.

## Analyze your own Android releases

Compare final merged manifests from the same application package and build variant. If you have Android SDK command-line tools, you can decode an authorized APK into text XML using the official [APK Analyzer](https://developer.android.com/tools/apkanalyzer):

```sh
apkanalyzer manifest print previous.apk > previous.xml
apkanalyzer manifest print candidate.apk > candidate.xml
python audit.py --fail-on-findings release-diff previous.xml candidate.xml
```

For source projects, Android Studio's Merged Manifest view or a merged build output can provide the input. See the official [manifest merger documentation](https://developer.android.com/build/manage-manifests).

One-off checks:

```sh
python audit.py manifest candidate.xml
python audit.py apk candidate.apk
python audit.py url "https://example.org"
```

The `apk` command does not decode the APK's binary XML or verify signatures. For signature verification, use the official SDK's [apksigner](https://developer.android.com/tools/apksigner) separately, then compare signing certificate fingerprints against a trusted expected identity. A valid signature alone does not prove the app is trustworthy.

## Development, CI and reproducibility

Run the regression tests with Python 3.10+:

```sh
python -m unittest discover -s tests -v
```

Tests cover parser errors, synthetic APK metadata, malformed URLs and security-sensitive manifest differences. The GitHub Actions workflow runs the same suite on Linux and Windows with Python 3.10 and 3.13. This workflow is configured, not a claim that the hosted check has already run.

See [docs/RELEASE_REVIEW.md](docs/RELEASE_REVIEW.md) for the recommended review workflow, [docs/REFERENCES.md](docs/REFERENCES.md) for design references and coverage boundaries, and [CONTRIBUTING.md](CONTRIBUTING.md) for ways to help.

## Privacy and limitations

- URL checks are deterministic heuristics, not live reputation or redirect analysis. They do not return URL paths, query tokens or credentials, but hostnames may themselves be sensitive.
- APK checks only review archive metadata and hash the input. They do not extract, install, execute or scan code or verify signatures.
- Manifest checks review explicit declarations in supplied XML. For release comparisons, use two fully resolved merged manifests of the same package and variant.
- Intent-filter and provider path declarations are fingerprinted to detect structural changes; the tool does not evaluate their full meaning, resource resolution, runtime grants, code changes or Android-version-specific defaults.
- Only basic input safeguards are implemented. Review authorized files in an isolated environment when dealing with potentially hostile content.
- This toolkit covers selected review prompts inspired by Android guidance and OWASP MASVS control areas. It does **not** establish MASVS compliance.

## Project status & contributions

This is a newly developed project; no adoption, production use, audit certification or third-party validation is claimed. See the [roadmap](ROADMAP.md) and [changelog](CHANGELOG.md). Contributions and genuine bug reports are welcome; see the [security policy](SECURITY.md) for responsible disclosure.

## License

MIT. AEGIS Mobile Audit is independent of the proprietary AEGIS SOVEREIGN Android application.
