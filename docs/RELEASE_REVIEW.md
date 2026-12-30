# Release review workflow

## 1. Establish a trusted baseline

Select a previous reviewed release of the same package, signing identity and build variant. Store its merged manifest in a trusted location, not one controlled by unreviewed pull requests. A baseline is not a security certification.

## 2. Prepare the candidate

Use Android Studio's merged manifest or official Android SDK APK Analyzer output. Do not feed an APK's binary XML directly into the decoded-manifest commands.

## 3. Produce a local review report

```sh
python audit.py --fail-on-findings release-diff previous.xml candidate.xml > review.json
```

The tool exits 1 when review indicators exist and 2 on input failure. Do not use shell constructs such as `|| true` in a release gate; doing so could suppress real input errors. Keep the report where reviewers can access it. Review locally before sharing, because names may be sensitive.

## 4. Triaging a change

- New permission: check the feature that needs it, consent, minimization, and whether a library requested it.
- Newly exported component: check why another app needs access and what authorization guards the code.
- Changed intent-filter or provider-rule fingerprint: review the actual old and new declarations. A changed fingerprint is not proof of access expansion.
- Changed settings or SDK declarations: inspect Android-version-specific defaults, the final manifest, and related app behavior.

Document the acceptance or correction of each warning in the real pull request. Do not conceal warnings to create a passing review.

## 5. Use separate controls

Independently verify APK signatures with official SDK tooling, inspect dependencies, conduct authorized code review, and test applicable runtime permissions and inter-app interactions. Do not approve a release solely on the output of this toolkit.

### Repeatable example

Run `python audit.py release-diff examples/baseline.xml examples/candidate.xml`.
Expected: three findings showing the synthetic permission, export and debugging changes; gate status 1 with the optional flag. A baseline-to-itself comparison returns no findings and a gate status of 0.

## Policy changes in 0.3

| Finding | What to review |
|---|---|
| `NEW_PROVIDER_URI_GRANTS` | A new provider enables grants, declares grant paths or uses an unresolved grant setting. Check the intended recipients and scope. |
| `PROVIDER_URI_GRANTS_CHANGED` | Compare the old and new grant settings even when the provider stays private. Omitted and explicit false compare equally. |
| `PROVIDER_PATH_RULES_CHANGED` | Compare path permissions and URI grant rules in the original XML. A fingerprint change can also mean access narrowed. |
| `ALIAS_TARGET_CHANGED` | An alias whose exported setting is true or unresolved points to another activity. Review the destination and its caller checks. |
| `COMPONENT_GUARD_CHANGED` | For aliases, compare the permission directly declared on the alias. Review app and target declarations separately. |
| `NETWORK_CONFIG_CHANGED` | Compare the referenced XML resources in both builds. An unchanged reference can hide changes inside the file. |

The comparison records provider grant settings and child grant counts, plus normalized alias targets, under `component_changes`. Network policy references appear in `application_flag_changes`. Missing or unresolved alias targets cause an input error. The tool does not verify that a named target actually exists.

See [references](REFERENCES.md).
