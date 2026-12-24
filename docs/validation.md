# Validation record

## Using these results

Start with the [quickstart](quickstart.md) to reproduce the synthetic approval example. The Splunk demo uses the generated pipeline after the source line. The Sentinel declaration combined with AI-010 passed local Kusto language analysis. Removing its request identifier column produced diagnostics. The XSIAM example gives expected results for a mapped test dataset. No live Sentinel or XSIAM execution is claimed.

The catalog badges refer to the query and replay bodies recorded at review time. The checks below describe separate releases. Do not add their totals together.

## Release 0.6.0 · 23 December 2026

All 58 rules are experimental. All prior AI query and replay digests are unchanged.

| Check | Evidence |
|---|---|
| AWS mapping | Local synthetic OCSF projections cover 11 operations. Tests include failed calls, missing fields, crossed resources, different actors, reversed order, tied timestamps and repeated deliveries. |
| Splunk | Ran all eight new generated demos individually in the connected lab. Each returned one group. AWS-001 through AWS-003 returned one hit each. AWS-004, AWS-005 and AWS-007 returned three each. AWS-006 and AWS-008 returned two each. No indexes were read. |
| Sentinel | Microsoft Kusto language service found zero diagnostics in 58 mapped queries, 12 variants and six field checks with synthetic table schemas. All 76 negative controls produced diagnostics after replacing the timestamp. |
| Cortex XSIAM | Local checks covered fields, source names, stage predicates and grouping. All five new threshold queries round-tripped through the subset parser. Three sequences had targeted checks. |
| Catalog | Chrome at 1280 and 390 pixels passed selection, search, source, query and replay checks. |

The mapper and searches were tested separately. No live AWS records, Sentinel workspace, XSIAM compiler, ingestion pipelines, native schedules or deployed alerts were tested. Check [the AWS prerequisites](aws-ocsf.md) before use.

## Release 0.5.0 · 23 December 2026

The 0.5.0 metadata migration preserves the query and replay bodies from 0.4.0. The existing execution and parser results apply to those unchanged bodies. New local tests cover identifiers, lifecycle fields, tactic relationships, cron cadence, date consistency, draft creation and expected results. No scheduled execution was tested or enabled.

All 50 rules remain experimental. Recheck mappings, result volume and platform behavior in the destination environment.

| Check | Result | Scope |
|---|---|---|
| YAML and generated files | 50 passed | Schema, unique IDs, generated queries and offline catalog |
| Synthetic logic | 50 passed | Distinct counts, grouping and negative examples, with dedicated ordering and baseline scenarios |
| Splunk lab | 50 passed | The first 19 replays are unchanged from their lab run. The next 31 ran in the lab before their translations were finalized. Each demo returned one expected group with the correct count |
| Sentinel KQL | 62 searches and 5 field checks passed locally | Microsoft Kusto language service 12.4.1 returned zero diagnostics using typed empty tables for the portable contract and documented connector columns. All 67 missing-timestamp controls produced diagnostics |
| XSIAM XQL | 50 templates and 7 variants checked locally | Connector field names were checked against an explicit inventory including the conditional OpenAI collector metadata. Forty-eight threshold queries round-tripped through a small subset parser. Two advanced queries had targeted checks for stages, groups and conditions. No vendor compiler was available |
| Offline catalog | Passed | Desktop and mobile Chrome checks covered selection, search, severity, format switching, clipboard and synthetic demo output |
| Live sources | Untested | No production data, SIEM connectors, Sentinel workspace, Cortex tenant, scheduler or deployed alerts were tested |

Review [the source-specific findings](field-review.md). The portfolio has 50 detections. The connector variants share the same aggregation and thresholds as their portable equivalents. The three XQL field checks are local diagnostics to run in the target workspace. No live XQL compiler was used. SPL queries and the 50 synthetic demos are unchanged since 0.3.0.

### Splunk replay results

Every replay replaces the first index and time selection line with `makeresults` and synthetic field assignments. All pipeline stages following that line are identical to the exported SPL. Source extraction, index access and the source time selector remain untested. The tools do not send searches to Splunk.

| Rules | Expected and observed result |
|---|---|
| AI-001, AI-003, AI-005, AI-013 | One group with 3 distinct hits each |
| AI-010, AI-011 | One group with 2 distinct hits each |
| AI-002, AI-004, AI-006–009, AI-012, AI-014–017 | One group with 1 hit each |
| AI-018 | Of nine simulated event pairs, only the strictly ordered pair in session `s-1` matched. Tied or reversed times, mismatched sessions, tenants, users, failed or low-risk sign-ins and missing session IDs stayed quiet |
| AI-019 | Across 420 records for six users, only `user-1` matched. It had 20 files, seven active historical days and a mean of four files per active day. Equality with the multiplier, insufficient history, repeated reads, failed reads and separate tenants stayed quiet |
| AI-020–050 | Each returned exactly one group for org-a with the hit count in its fixture. AI-028 returned 10 distinct tools and AI-037 returned 20 distinct requests. All 31 expected counts matched |

For AI-001 through AI-017 and AI-020 through AI-050, each replay mixes positive events with one duplicate, a near miss and a separate group below threshold with a missing ID. Choose **Splunk demo** in the offline catalog or open the corresponding file in `dist/splunk-demo` after export. Run in Splunk Search to reproduce the results. The demo files contain synthetic metadata only.

The badges in the catalog use the reviewed query and replay digests in `tests/validated.json`. A change to any platform query or the demo invalidates that rule’s badges on rebuild. The ledger records a past review. CI runs only the local checks. Before refreshing a digest, rerun the synthetic lab replay, Kusto analysis and local checks and document the scope here.

## Repeat the checks

From the repository root, run the commands in the [README](../README.md#check-and-export-locally). The offline suite checks consistency and reference behavior. The platform checks require separate tools. The [synthetic examples](../tests/examples.yaml) provide event examples and expected counts. Sequence fixtures include a starting event. The [replay builder](../tools/splunk_replay.py) adds boundary cases and historical data.

### Splunk example

This search replaces AI-001's source with five synthetic events. It includes three distinct flagged requests, a duplicate and a clear request. Expect one group with `hits=3`.

```spl
| makeresults count=5
| streamstats count AS n
| eval feed="prompt_shields", operation="screen_prompt", verdict=if(n=5,"clear","flagged"), tenant_id="org-a", actor_id="user-a", app_id="chat-a", request_id="id-".tostring(if(n=4,1,n))
| where feed="prompt_shields" AND operation="screen_prompt" AND verdict="flagged" AND len(tenant_id)>0 AND len(actor_id)>0 AND len(app_id)>0 AND len(request_id)>0
| stats max(_time) AS last_seen BY tenant_id actor_id app_id request_id
| stats count AS hits max(last_seen) AS _time BY tenant_id actor_id app_id
| where hits >= 3
```

### Sentinel schema check

Prepend this declaration to a portable AiAudit_CL KQL query to check column names and types against empty input. Remove it before using real data. The local check used Microsoft's [Kusto language service](https://www.npmjs.com/package/@kusto/language-service-next) with the same schema and an unknown-column negative control.

```kusto
let AiAudit_CL = datatable(
    TimeGenerated:datetime, feed:string, operation:string, verdict:string, outcome:string,
    tenant_id:string, actor_id:string, request_id:string, app_id:string, region_id:string,
    target_id:string, policy_id:string, event_uid:string,
    device_id:string, session_id:string, previous_state:string
) [];
```

For the AWS mapped queries, use this declaration instead.

```kusto
let AwsOcsfApi_CL = datatable(
    TimeGenerated:datetime, tenant_id:string, actor_id:string, region_id:string,
    target_id:string, policy_id:string, feed:string, operation:string, outcome:string
) [];
```

For connector variants, substitute the matching table name and schema from [the inventory](../profiles/schemas.json). Do not use the portable test table for a connector query. Top-level checks cannot guarantee dynamic JSON members exist.

### XSIAM verification

The local round-trip test is independent of the renderer but cannot establish vendor compatibility. In XQL Search, select a mapped dataset and inspect the fields before applying the filters. For threshold rules, confirm one row per unique identifier within each group after the first aggregation. For AI-018 check event ordering and session scope. For AI-019 check the 14-day span, number of active periods and daily mean. Confirm the final count, timestamp and threshold with a positive and a negative case before enabling a correlation rule.
