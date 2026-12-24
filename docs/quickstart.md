# From a rule to a first search

[Project home](../README.md) · [Detection index](detections.md) · [Field matrix](field-matrix.md) · [Test results](validation.md)

## Choose a rule

Use the [Markdown index](detections.md) in a repository viewer. For interactive filtering, extract the entire archive and open `catalog.html` locally. Search for an ID, title, API operation or MITRE technique. Select the platform before copying. A rule's **Schedule disabled** panel shows proposed timing and grouping.

| What you have | What to use |
|---|---|
| No telemetry or SIEM access | Read the worked example below or run the local [AWS example](#local-aws-example). |
| A Splunk search window | Select **Splunk demo** for synthetic data. **Splunk SPL** searches a mapped index. |
| An existing Sentinel or XSIAM connector | Filter by connector availability, then check **Query source** and the [connector requirements](field-review.md). |
| A custom event source | Select **Mapped** when a selector appears. Use the [field matrix](field-matrix.md) to check every required field. |

The catalog defaults to the connector query when one exists for the selected platform. YAML stores portable queries under `queries` and optional alternatives under `connector_queries`. Copy only the query body from YAML. Leave out the key and the YAML block indicator.

## Worked example

[AI-010](../detections/ai/AI-010.yaml) asks whether one single-use approval authorized more than one distinct execution in 30 minutes. The same approval ID can exist in different tenants. A second audit record for the same logical execution should count only once.

These six synthetic rows model the Splunk demo. All have `feed=agent_approvals`, `operation=consume_single_use` and a recent event time.

| tenant_id | target_id | request_id | outcome | Contribution |
|---|---|---|---|---|
| org-a | approval-a | id-1 | executed | First execution |
| org-a | approval-a | id-2 | executed | Second execution |
| org-a | approval-a | id-1 | executed | Duplicate |
| org-a | approval-a | id-4 | rejected | Excluded |
| org-b | approval-a | id-5 | executed | Separate tenant below threshold |
| org-b | approval-a | empty | executed | Missing identifier |

**Expected result** is one row for `org-a` and `approval-a` with `hits=2` and the latest qualifying timestamp. Change `id-2` to `id-1` and the result should be empty. Confirm the grant really was single-use before investigating misuse.

### Splunk SPL

1. In the local catalog, choose **AI-010 → Splunk demo → Copy**. Confirm the first line is `| makeresults count=6`.
2. Paste the complete search into Splunk Search and run it. Compare the result with the expected row above. To try a negative control, change the final cutoff in your copy to `hits >= 3`.
3. For your own data, switch to **Splunk SPL** and map the index, sourcetype and field names. The demo bypasses these source and time-selection steps.

### Microsoft Sentinel KQL

For a synthetic check in a query window, paste this declaration. On the very next line append **AI-010 → Sentinel KQL**, including its first line `AiAudit_CL`. Run the declaration and search together. This local query variable supplies all six rows.

```kusto
let AiAudit_CL = datatable(tenant_id:string, target_id:string, request_id:string, outcome:string)
[
    "org-a", "approval-a", "id-1", "executed",
    "org-a", "approval-a", "id-2", "executed",
    "org-a", "approval-a", "id-1", "executed",
    "org-a", "approval-a", "id-4", "rejected",
    "org-b", "approval-a", "id-5", "executed",
    "org-b", "approval-a", "",     "executed"
]
| extend TimeGenerated = ago(5m), feed = "agent_approvals", operation = "consume_single_use";
```

Remove the declaration before adapting the query to a real table or function. Verify the time column and string fields. A schema check alone cannot confirm that nested values are populated.

### Cortex XSIAM XQL

AI-010 requires a mapped dataset. In an authorized test dataset, use the six rows above with the two constant fields and a recent `_time`. Leave the missing ID empty. Open **AI-010 → XSIAM XQL** and replace `ai_audit` with the test dataset name.

In XQL Search, check the output through the first `comp` before running the whole query. Expect three distinct tenant, approval and request combinations. The second aggregation groups them into two tenants. The threshold leaves only `org-a`. Verify this behavior in your tenant. The repository checks XQL locally without a vendor runtime.

## Local AWS example

From the repository root use Python 3.11 or newer. The converter uses the standard library and reads JSON Lines from standard input. No cloud credentials, extra packages or separate OCSF clone are needed.

**macOS or Linux**

```sh
python3 tools/aws_ocsf.py < tests/aws-ocsf.jsonl
```

**PowerShell**

```powershell
Get-Content tests/aws-ocsf.jsonl | python tools/aws_ocsf.py
```

Expect `2 rows projected, 0 input records skipped`. The events show a vault lock removal followed one minute later by a recovery point lifecycle change for `vault-a`. This tests extraction. To test the ordered search, open **AWS-003 → Splunk demo** and expect one group with `hits=1`. The JSON file contains fixed historical timestamps. See [AWS mapping](aws-ocsf.md) for supported inputs and skipped records.

## Map a real source

These are example names for the portable queries. The library creates no data sources.

| Platform | AI source | AWS source | Event time |
|---|---|---|---|
| Splunk | `index=ai_security sourcetype=ai:audit` | `index=aws_security sourcetype=aws:ocsf:api` | `_time` |
| XSIAM | `ai_audit` | `aws_ocsf_api` | `_time` |
| Sentinel | `AiAudit_CL` | `AwsOcsfApi_CL` | `TimeGenerated` |

1. Check `requirements.fields` and [source recipes](telemetry.md). Confirm event time, tenant boundary, stable IDs, and the exact meaning of success or denial. Use a non-secret grant identifier for AI-010.
2. Test an expected match and a near miss. Check the count, grouped entities and latest timestamp. Validate negative results against known source events.
3. Review benign cases and measure ingestion delay. Compare the proposed [interval and lookback](schedules.md) with your scheduler. AI-019 and AI-037 require manual XSIAM schedule review.
4. Before enabling any native alert, assign an owner, decide how repeated groups will be suppressed and confirm the response procedure. Save a copy of the prior configuration for rollback. Review the [validation limits](validation.md).

## Exported files

Run the [setup and export commands](../README.md#check-and-export-locally) from the project root. A source checkout does not include `dist/`. Each export writes the current files and can overwrite earlier versions. It does not remove old files for retired rules. Use a fresh checkout for release packaging.

| Under `dist/` | Purpose |
|---|---|
| `splunk/`, `sentinel/`, `xsiam/` | One mapped query per rule in `.spl`, `.kql` or `.xql` format |
| `sentinel-connectors/`, `xsiam-connectors/` | Additional queries for supported connectors only |
| `sentinel-checks/`, `xsiam-checks/` | Workspace diagnostics. Review the query and source before running. XSIAM checks read dataset rows. |
| `splunk-demo/` | Synthetic replays using `makeresults` |

## Troubleshooting

| Symptom | Check |
|---|---|
| Catalog displays raw HTML or no rules | Extract the archive, open the local HTML in a browser with JavaScript enabled and clear all filters. |
| Copy shows “Selected · use Copy” | Use the system copy shortcut on the selected text. |
| Source missing or unknown field | Confirm the platform, connector versus mapped query and case-sensitive field names. Verify the source actually exists. |
| No hits despite an expected event | Check timestamps, outcome, required IDs, duplicates and group boundaries. Pairs require strict ordering. A baseline needs sufficient active history. |
| Repeated alerts | Compare the run interval with the lookback and group keys before suppressing repeats. |
| Generated files are stale | In a working copy, follow the [rebuild procedure](../CONTRIBUTING.md#rebuild-and-check). Preserve local edits outside generated sections. |
| Dependency installation fails | Check `uv --version`, Python 3.11+ and dependency access. First-time setup can require network access. The YAML and local catalog remain usable. |
