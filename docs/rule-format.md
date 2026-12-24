# Detection YAML · schema 1.0.0

Choose the [AI rule](../templates/detection.yaml) and [AI fixture](../templates/fixture.yaml), or the [AWS rule](../templates/aws-detection.yaml) and [AWS fixture](../templates/aws-fixture.yaml). The [authoring guide](../CONTRIBUTING.md) covers the draft tool. The schema is a project format for carrying queries and deployment guidance across three platforms. Native saved searches, correlation rules and analytics rules require their own platform configuration.

## Editable section

| Field | Purpose |
|---|---|
| `id`, `uuid` | Stable human-readable ID and unique UUIDv4. Keep both when revising a rule. |
| `schema_version`, `version` | Contract version and independent positive integer revision. |
| `author`, `created`, `modified`, `license` | Attribution, quoted ISO dates and MIT licensing. Creation dates cannot follow modification dates. |
| `title`, `category`, `description`, `severity`, `status` | Scope, analyst priority and maturity. Start new rules as experimental. |
| `techniques`, `unmapped_reason` | Most specific supported IDs. Supply a reason only when the list is empty. |
| `source`, `reference` | Telemetry description and a supporting HTTPS reference. |
| `logic` | Time window, source predicates and grouping. Use the distinct-count, ordered-pair or historical baseline shape. |
| `run_every_minutes` | Proposed interval in minutes. Allowed values are 5, 10, 15, 20, 30 and 60. |
| `triage`, `false_positives`, `tuning` | At least two investigation steps, one benign explanation and concrete tuning advice. |

See [AI-001](../detections/ai/AI-001.yaml) for a sub-technique, [AI-015](../detections/ai/AI-015.yaml) for an Enterprise ATT&CK role change, [AI-018](../detections/ai/AI-018.yaml) for ordered events and [AI-019](../detections/ai/AI-019.yaml) for historical aggregation.

## Generated section

Run `uv run --frozen python tools/library.py build` after editing the source. The marker separates editable fields from derived content. The check command rejects stale output. Edit the source fields or renderer when changing a generated value.

- **MITRE** separates Enterprise ATT&CK from ATLAS. Each entry lists its parent technique, optional sub-technique, names, URLs and the framework's related tactics. Tactic membership is reference information. It does not prove every tactic occurred. See the [reviewed metadata](../profiles/mitre.json) and [mapping rationale](coverage.md).
- **Alert** emits one result per qualifying group. The search already applies its threshold. Alert on more than zero rows. The grouping fields identify matching entities. Suppression starts off. For overlapping windows, decide how to deduplicate repeated groups without hiding new activity.
- **Requirements** lists the detection type, required normalized fields and per-platform timestamp. Connector-specific paths are in [the field review](field-review.md).
- **Testing** points to a synthetic case by ID. `expected_hits` is the expected count in the returned group. `expected_rows` is the number of matching groups.
- **Queries** contains the generated SPL, XQL and KQL. Optional `connector_queries` provides source-specific alternatives.

## Timing and deployment

The [schedule table](schedules.md) is a planning aid. No install or activation occurs. The interval cannot exceed the detection window. The generator staggers minutes by numeric rule ID modulo interval. AI-001 runs at minutes 1, 11, 21, 31, 41 and 51 under the proposed schedule. Repeated rolling windows can generate the same finding more than once. A non-overlapping search may miss activity split across a boundary. Measure ingestion delay before activation.

- **Splunk** uses a [five-field cron expression](https://help.splunk.com/en/splunk-enterprise/alert-and-respond/alerting-manual/10.0/create-alerts/use-cron-expressions-for-alert-scheduling). Verify the search head or owner time zone is consistent with the proposed UTC schedule. Dispatch bounds mirror the inline search bounds. Change both together if applying a local delay.
- **Sentinel** uses [scheduled-rule frequency and period](https://learn.microsoft.com/azure/sentinel/scheduled-rules-overview) represented as ISO 8601 durations. AI-019 compares 24 hours with 13 preceding days, so its full period is 14 days and its proposed interval is one hour. See [Microsoft's analytics guidance](https://learn.microsoft.com/en-us/azure/sentinel/isv/sentinel-analytic-rules-creation).
- **Cortex XSIAM** uses the scheduled mode, crontab and search window conventions in [Palo Alto's correlation rule example](https://github.com/demisto/content/blob/390f23164a81ea1b0042f2ad7465a82001e4576f/Packs/CyberArkIdentity/CorrelationRules/CyberArkIdentity_Correlation_0.yml). This project flags intervals below ten minutes or lookbacks longer than seven days for manual review. These are conservative portability checks. Confirm limits on the target release. AI-037 and AI-019 keep their original interactive XQL and omit automatic crontab suggestions. Reconcile interactive timeframe clauses with the correlation scheduler before use.

## Source verification

The generator reads a local snapshot of [MITRE ATLAS 2026.12](https://github.com/mitre-atlas/atlas-data/blob/main/dist/v6/ATLAS-2026.12.yaml) parent and tactic relationships. Enterprise mappings were checked against [T1098.001](https://attack.mitre.org/techniques/T1098/001/), [T1098.003](https://attack.mitre.org/techniques/T1098/003/), [T1136.003](https://attack.mitre.org/techniques/T1136/003/) [T1110](https://attack.mitre.org/techniques/T1110/), [T1490](https://attack.mitre.org/techniques/T1490/), [T1685](https://attack.mitre.org/techniques/T1685/) and [T1685.002](https://attack.mitre.org/techniques/T1685/002/). Recheck relationships before introducing additional IDs. Authoring conventions draw on the [Sigma rule specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html). No Sigma compatibility or direct SIEM import is implied.
