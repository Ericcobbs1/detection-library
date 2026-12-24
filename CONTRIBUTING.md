# Contributing to Detection Library

[Project home](README.md) · [Rule format](docs/rule-format.md) · [Validation record](docs/validation.md) · [Security reporting](SECURITY.md)

Use synthetic examples only. Keep credentials, customer logs, prompts, internal URLs, tenant identifiers and raw payloads out of issues, fixtures, screenshots and commits. Contributions are shared under the [MIT License](LICENSE). Cite the original source for behavior and field definitions.

## Set up

Open the folder containing `pyproject.toml`. Use Python 3.11 or newer and [uv](https://docs.astral.sh/uv/getting-started/installation/). Start on a focused branch. Run the [README setup checks](README.md#check-and-export-locally) before changing a rule to establish a baseline.

In VS Code, open the repository root so `.vscode/settings.json` can associate the JSON schema with rule files. An editor with YAML schema support can show validation feedback. **Run Task** offers rebuild, check, test and export tasks. The terminal workflow works without editor extensions.

## Choose a change

- **Documentation or tooling** — Edit the relevant source and run the checks below. The creator of a new guide should link it from the README or an existing guide.
- **Existing rule** — Keep the ID and UUID. Increment `version`, update `modified` and edit only the part above the generated marker. Revisit the companion fixture, tuning and references.
- **New rule** — Search the [index](docs/detections.md) by behavior and check the applicable [AI](docs/ai-coverage-review.md) or [AWS](docs/aws-ocsf.md) coverage review. Describe the additional signal. Confirm the ID is unused before creating a draft.

## Create a draft

Run one command with an unused ID, your title and author name.

```sh
uv run --frozen python tools/new_rule.py AI-051 --title "New AI detection" --author "Your name"
uv run --frozen python tools/new_rule.py AWS-009 --title "New AWS detection" --author "Your name"
```

The tool writes `drafts/<ID>.yaml` and `drafts/<ID>.fixture.yaml`. Both are ignored by Git. The draft includes a new UUID, dates and sample fields. It is intentionally incomplete until you replace the examples.

1. Fill in the behavior, source, severity, authoritative reference, grouping, time window, cadence and threshold. Include at least two triage steps, likely benign causes and actionable tuning guidance. Begin with `status: experimental`.
2. Choose the most specific supported technique IDs. When evidence is insufficient, set `techniques: []` and provide `unmapped_reason`. For a new MITRE ID verify the parent and tactics, then update [MITRE metadata](profiles/mitre.json), [display names](docs/techniques.json) and [coverage rationale](docs/coverage.md).
3. Move the rule to `detections/ai/` or `detections/aws/`. Merge the entire keyed fixture block into [tests/examples.yaml](tests/examples.yaml) once. Keep the fixture out of the detection directories. Include positive events, the expected hit count and a negative override.
4. Update [AI source recipes](docs/telemetry.md) or [AWS mapping](docs/aws-ocsf.md). Include required enrichment, actor scope and missing-field behavior. Add targeted tests for new logic and record user-facing changes under **Unreleased** in [CHANGELOG.md](CHANGELOG.md).

### Logic and fixtures

| Shape | Reference | What to verify |
|---|---|---|
| Distinct count | [AI-010](detections/ai/AI-010.yaml) | Use a distinct ID outside the grouping keys. Test a duplicate, one below threshold, a missing key and a separate tenant. |
| Ordered pair | [AI-018](detections/ai/AI-018.yaml) or [AWS-003](detections/aws/AWS-003.yaml) | Include `preceded_by` and omit the threshold and distinct field. Test tied and reversed times and mismatched entities. |
| Historical comparison | [AI-019](detections/ai/AI-019.yaml) | Use a 1440-minute current period and up to 13 preceding days. Verify the minimum active history and multiplier boundary. |

Reuse the [synthetic renderer](tools/splunk_replay.py) only when it represents the new logic. New sequence or baseline shapes need dedicated replays and tests. When changing AWS mappings, update [the parameter map](profiles/aws-ocsf.json), [converter](tools/aws_ocsf.py) if needed and [OCSF tests](tests/test_aws.py).

For connector variants, verify the raw fields and cite a public schema in [the inventory](profiles/schemas.json). Add a projection in [connectors.yaml](profiles/connectors.yaml). Its `matches` must equal the portable predicates. Document conditional fields and check the [field matrix](docs/field-matrix.md).

## Rebuild and check

Run from the repository root after `uv sync --locked`.

```sh
uv run --frozen python tools/library.py build
uv run --frozen python tools/library.py check
uv run --frozen python -m unittest discover -s tests -v
uv run --frozen python tools/library.py export
git diff --check
git status --short
```

| Edit this source | Rebuild these outputs |
|---|---|
| Rule source above the marker, profiles, renderers and fixtures | Generated YAML sections and `catalog.html` |
| [Catalog template](tools/catalog.html) | `catalog.html` |
| Rule inventory and [index generator](tools/rule_index.py) | README inventory block and `docs/detections.md` |
| Rule inputs and [library builder](tools/library.py) | `docs/field-matrix.md` and `docs/schedules.md` |

Review the regenerated changes and commit them with the source. Keep `dist/`, `drafts/`, local environments and deployment-specific edits outside the commit. Dependency changes should include both `pyproject.toml` and `uv.lock`.

## Before submitting

Open `catalog.html` locally and try the changed rule on each tab. Compare the generated predicates, grouping, timing and demo count. Report which checks passed, failed, were blocked or remain untested. Distinguish a synthetic replay from a live connector test.

Changes to query or replay text invalidate the recorded badges on rebuild. Leave pending results visible until the [validation procedure](docs/validation.md#repeat-the-checks) has been repeated and documented. Do not refresh `tests/validated.json` just to restore a badge. The [CI workflow](.github/workflows/validate.yml) runs local checks and exports without SIEM credentials.
