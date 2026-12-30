# References and scope

Checked December 30, 2026. The toolkit's implementation is original and intentionally limited. These links provide design context rather than copied implementations or assertions of certification.

| Source | How it informed the toolkit | Not implemented |
|---|---|---|
| [Android provider](https://developer.android.com/guide/topics/manifest/provider-element) | Review temporary URI grants independently of exported status. | Runtime sharing and recipient analysis. |
| [Android activity alias](https://developer.android.com/guide/topics/manifest/activity-alias-element) | Compare the declared alias permission and target. | Target existence or authorization in code. |
| [Android: exported component risks](https://developer.android.com/privacy-and-security/risks/android-exported) | Compare changes in explicitly declared component visibility and access guards. | Full Android defaults and runtime authorization testing. |
| [Android: application manifest attributes](https://developer.android.com/guide/topics/manifest/application-element) | Review changes in declared debugging, backup and cleartext settings. | Effective network and backup policy or platform-dependent behavior. |
| [Android: manifest merging](https://developer.android.com/build/manage-manifests) | Use final merged manifests when reviewing two build variants/releases. | Manifest merger itself. |
| [Android: APK Analyzer CLI](https://developer.android.com/tools/apkanalyzer) | Document a supported way to produce decoded manifest input from an APK. | Binary XML decoding and automatic SDK invocation. |
| [Android: apksigner](https://developer.android.com/tools/apksigner) | Treat signature verification as a separate required investigation, not as ZIP hashing. | Signature validation or certificate trust decisions. |
| [OWASP Mobile Application Security Verification Standard](https://mas.owasp.org/MASVS/) | Broad context for permission minimization, platform interaction and network security review. | MASVS verification, certification and comprehensive mobile app testing. |

The checks do not constitute a MASVS assessment. Revalidate references, test coverage, and limitations when changing the rules.
