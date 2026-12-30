# Turn a local audit into a review checklist

Suppose you want a second pair of eyes on an Android release without posting internal package names or destinations in a public issue. Start with the [synthetic audit](../examples/demo-report.json) or any one of the four AEGIS JSON outputs.

## 1. Prepare two views

Run the following in the repository root with Python 3.10 or later.

```sh
python review.py examples/demo-report.json -o review.md
python review.py examples/demo-report.json --private-html -o review.private.html
```

- **Markdown** groups known rules, shows counts and suggests a task for each. The title, prompts and rule names come from a fixed list. Unknown codes become `OTHER`. The report kind and categories can still reveal sensitive information. Review the file yourself before sharing it.
- **Private HTML** shows each finding's code and detail as escaped text with a temporary checkbox. Open it locally and use Print to save a copy. Reloading can lose your checks. This file can reveal internal names and other sensitive details. Keep it out of public repositories.

[Read the expected Markdown result](../examples/review.md). The output on disk is deterministic for a given input.

## 2. Use your own evidence

```sh
python audit.py release-diff previous.xml candidate.xml > review.private.json
python review.py review.private.json -o review.md
```

Use decoded, merged manifests from the same package. For a quick local check with no saved JSON, use a pipe.

```sh
python audit.py manifest examples/candidate.xml | python review.py -
```

Keep the original `audit.py --fail-on-findings` exit code for CI decisions. Piping can hide the first command's status. A successful render only tells you the checklist was generated.

## 3. Interpret the result

Check the private evidence and the original JSON for every rule group. A zero count does not establish safety. The renderer checks the report kind and finding structure, without authenticating a report or validating every field.

Maximum input is 4 MiB and 2,000 findings. The tool accepts JSON bytes including UTF-8 and UTF-16 with a BOM. Duplicate object keys, unknown report kinds and invalid finding fields fail with status 2. Output is UTF-8. Use `-o` to refuse overwriting an existing file. Shell redirection can overwrite files before Python starts.
