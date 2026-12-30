# Contributing

Contributions are welcome. Keep additions small, defensive, reproducible and explainable.

1. Open an issue explaining the problem and intended behavior. Do not upload private APKs, credentials, personal data or live malicious links.
2. Add or update synthetic tests covering both a warning and a benign or invalid case.
3. Run `python -m unittest discover -s tests -v`.
4. Submit a pull request describing the change, limitations and validation.
5. Maintainers review for correctness, privacy, input safety and clear user-facing warnings.

Avoid dependencies unless a clear maintenance or security benefit is demonstrated. Do not claim a finding proves malware. Use example domains and generated harmless files in tests.

## Community conduct

Be respectful, focus on technical evidence, and do not harass other contributors. Keep discussion defensive and avoid sharing private or harmful artifacts.
