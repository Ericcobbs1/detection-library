# Detection Library

Investigate AI and AWS activity with **Splunk SPL**, **Cortex XSIAM XQL** and **Microsoft Sentinel KQL**. Each YAML rule describes the behavior, required evidence, three searches, investigation steps, false positives and tuning options.

<!-- inventory -->
**58 detections · 174 portable queries · 19 connector variants**
<!-- /inventory -->

[Browse AI rules](docs/detections.md#ai-detections) · [Browse AWS rules](docs/detections.md#aws-detections) · [First search](docs/quickstart.md) · [Test results](docs/validation.md)

## Start here

1. **Reading on GitHub?** Use the [detection index](docs/detections.md). Open a rule and find `queries` for your platform. Start with [AI-010, repeated use of a single-use approval](detections/ai/AI-010.yaml) or [AWS-003, a vault lock removal followed by a lifecycle change](detections/aws/AWS-003.yaml).
2. **Want the interactive catalog?** Download and extract the repository, then open [catalog.html](catalog.html) locally in a browser. Search by rule ID or API operation. No Python, server or sign-in is needed. The GitHub file preview shows source code.
3. **Want to try a search?** In the catalog select **AI-010 → Splunk demo → Copy**. Run it in Splunk Search. Expect one row with `hits=2`. The demo uses synthetic events and reads no indexes. The [quickstart](docs/quickstart.md) also covers Sentinel, XSIAM and a local AWS example.

**All rules are experimental and schedules start disabled.** These YAML files describe detections in the library’s own format. Using a query with real events requires a compatible source, local field verification and tuning. No tool in this repository connects to a SIEM or deploys an alert.

## Find the right guide

| I want to… | Start with |
|---|---|
| Check whether my data supports a rule | [Field matrix](docs/field-matrix.md) and [connector prerequisites](docs/field-review.md) |
| Map AI events or AWS CloudTrail records | [AI source recipes](docs/telemetry.md) and [AWS OCSF mapper](docs/aws-ocsf.md) |
| Review ATT&CK and ATLAS assignments | [Mapping rationale](docs/coverage.md) and [AI coverage research](docs/ai-coverage-review.md) |
| Plan alerting and avoid repeated notifications | [UTC schedules](docs/schedules.md) and [rule format](docs/rule-format.md#timing-and-deployment) |
| Diagnose an empty search or unexpected hits | [Troubleshooting](docs/quickstart.md#troubleshooting) and [validation record](docs/validation.md) |
| Add a detection or fix one | [Contribution guide](CONTRIBUTING.md), [AI template](templates/detection.yaml) and [AWS template](templates/aws-detection.yaml) |

## Check and export locally

Only contributors and people generating individual query files need this setup. Use Python 3.11 or newer and [uv](https://docs.astral.sh/uv/getting-started/installation/). In a terminal at the repository root, run the following commands. The first sync may download dependencies.

```sh
uv sync --locked
uv run --frozen python tools/library.py check
uv run --frozen python -m unittest discover -s tests -v
uv run --frozen python tools/library.py export
```

The final command writes [query files and diagnostics](docs/quickstart.md#exported-files) under `dist/`. This directory is generated locally and excluded from Git. Keep customized searches in a separate location to avoid overwriting them.

## Repository layout

| Path | Contents |
|---|---|
| [detections/ai](detections/ai/) and [detections/aws](detections/aws/) | One YAML file per rule. Edit the section above the generated marker. |
| [docs](docs/) | User guides, coverage research, generated tables and validation evidence |
| [profiles](profiles/) | Connector projections, normalized fields, AWS request fields and reviewed MITRE mappings |
| [templates](templates/) and [schema.json](schema.json) | Rule and fixture starters plus the machine-readable contract |
| [tools](tools/) | Local builder, catalog template, draft generator, replay builder and OCSF converter |
| [tests](tests/) | Synthetic fixtures, regression tests and previous validation digests |

Created by **Eric Cobbs** · [MIT License](LICENSE) · [Changelog](CHANGELOG.md) · [Report a security concern](SECURITY.md)
