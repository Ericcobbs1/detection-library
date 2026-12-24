# Changelog

## Unreleased

- Added a generated [rule index](docs/detections.md), a [first search walkthrough](docs/quickstart.md) for all three platforms, and checks for documentation links and synthetic examples.
- Updated contribution, issue reporting and security guidance. Added a VS Code export task. Detection logic and queries are unchanged.

## 0.6.0 · 2026-12-23

- Added eight AWS rules and 24 mapped searches with disabled schedules. All 50 AI definitions are unchanged.
- Added the AWS [coverage review and OCSF mapping guide](docs/aws-ocsf.md), local JSON Lines converter, AWS draft template and synthetic tests.
- Extended the catalog, field checks, exports and [validation record](docs/validation.md) to both rule families.

## 0.5.0 · 2026-12-23

- Migrated 50 rule files to schema 1.0.0 with UUIDs, authorship, dates, licensing, MITRE mappings, disabled schedules, alert conditions, field requirements and expected replay results.
- Added templates, an isolated draft generator, validation tests and a UTC schedule table.
- Preserved all query bodies and connector variants.

## 0.4.0 · 2026-12-23

- Reviewed the XQL and KQL inputs for all 50 detections. Documented the distinction between mapped sources and connector schemas.
- Added 12 Sentinel and 7 XSIAM connector variants, eight source checks, a per-rule matrix and source selection in the catalog.
- Preserved the portable queries, SPL and synthetic replays.

## 0.3.0 · 2026-12-23

- Added AI-020 through AI-050 across shadow AI, agent and MCP activity, data exposure, resource abuse, identity and supply chain monitoring.
- Expanded to 50 rules, 150 query translations and 50 synthetic Splunk replays.
- Added a filterable coverage view, technique references and validation badges tied to query versions.
- Added MIT licensing, contribution templates and read-only GitHub Actions checks.

## 0.2.0 · 2026-12-23

Added ten detections including ordered session correlation and rolling historical comparison. Added 19 synthetic Splunk demos.

## 0.1.0 · 2026-12-23

Introduced nine YAML definitions, three query formats and the offline catalog.
