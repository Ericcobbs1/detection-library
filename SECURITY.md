# Reporting a security concern

For a suspected vulnerability in the repository tools, unsafe generated content or an accidental disclosure, use the repository’s private vulnerability reporting option if available. Otherwise contact the maintainer, Eric Cobbs, through a verified private channel. If you cannot find one, open a public issue requesting a private contact method and omit sensitive details.

Include the affected file or rule ID, revision, expected behavior, observed impact and a minimal synthetic example. Remove credentials, tenant identifiers, internal URLs, names, prompts and production telemetry. Do not attach live exports. If a credential was exposed, follow your organization's incident process and revoke or rotate it promptly.

For ordinary field mapping problems, false positives and documentation errors, use the [bug report template](.github/ISSUE_TEMPLATE/bug.md). See the [validation record](docs/validation.md) for tested versions and limitations.
