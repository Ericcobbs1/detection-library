# Mapping local telemetry

See the [connector review](field-review.md) and [rule matrix](field-matrix.md) for direct source alternatives and field checks.

The searches use a shared event shape so each platform can evaluate the same conditions. Create a view or saved function, normalize at ingestion, or replace the relevant field names and filter values in a copy of the query. Choose the least costly approach for your environment. No mapping is installed by this repository.

For AWS-001 through AWS-008, start with the [AWS OCSF input guide](aws-ocsf.md). The AWS source, request projections and affected-region handling are specific to these eight rules.

## Event contract

Use one scalar string per named field, plus the native timestamp. Set missing or whitespace-only values to null or empty. Preserve stable IDs and canonical label casing. Normalize aliases before searching. Do not fill missing grouping keys with a common placeholder, which could combine unrelated events.

| Field | Meaning |
|---|---|
| `_time` or `TimeGenerated` | UTC event time from the source, represented as a platform timestamp |
| `feed`, `operation` | Exact source family and action values in the rule |
| `verdict`, `outcome` | Independent decision and actual disposition, where required |
| `tenant_id` | Stable organization or cloud account boundary |
| `actor_id` | Stable principal ID, scoped to the tenant. Distinguish service accounts from users |
| `app_id` | Application or destination instance, including the destination tenant when relevant |
| `policy_id`, `region_id` | Stable policy identifier or cloud region |
| `request_id` | Logical inference request or tool call ID, stable across duplicate audit records |
| `event_uid` | Original audit event identifier |
| `target_id` | Opaque document ID, tool ID, key tracking ID or guardrail identifier as specified below |
| `previous_state` | Verified state immediately before a change, scoped to the same entity and control |
| `device_id`, `session_id` | Stable endpoint identity or verified session correlation key |

A rule requires the fields named in its `where`, `group_by`, optional `preceded_by` and optional `distinct_by` clauses plus time. Retain source IDs in your approved audit system for investigation. Avoid logging prompts, responses, file contents, key material or tool arguments. Keep error, timeout and missing states distinct from successful decisions.

## Source recipes

### AI-001 and AI-002 · Azure Prompt Shields

Use the [Prompt Shields response](https://learn.microsoft.com/en-us/azure/ai-services/content-safety/quickstart-jailbreak) and application request metadata. Set `feed=prompt_shields`. Supply identity, application, tenant and request IDs from the calling service.

- For `screen_prompt`, map a true `userPromptAnalysis.attackDetected` to `verdict=flagged`.
- For `screen_document`, pair each `documentsAnalysis` result with the corresponding submitted document. Set `target_id` to its opaque document ID. Require a true `attackDetected` for that item and separate gateway evidence that the same item reached the model request before setting `outcome=forwarded`. A request-level allow decision is insufficient if documents may be removed. Skip AI-002 when the correlation is unavailable.

### AI-003 · Gateway data loss prevention

Define `feed=ai_gateway` and `operation=inspect_input` for submissions to AI applications. Derive `verdict=sensitive` from a qualifying classification and `outcome=blocked` from the final enforcement action. Record the matching policy ID. A monitor-only policy hit does not count. See [Microsoft’s DLP overview](https://learn.microsoft.com/en-us/purview/dlp-learn-about-dlp) for policy context. These labels are local conventions.

### AI-004 · Agent approval audit

Join the approval ledger and tool runtime using tenant, application, tool and immutable call ID. Resolve the decision in force when execution occurred. Map the agent principal to `actor_id`, the tool to `target_id` and the call ID to `request_id`. Emit `agent_runtime / tool_call / denied / executed` only for an explicit denial with an execution receipt. A requested call, later override or rejected attempt is insufficient. The [MCP tool specification](https://modelcontextprotocol.io/specification/2025-11-25/server/tools) describes the interaction. Your application must supply the audit trail.

### AI-005 and AI-006 · OpenAI organization audit logs

Use the [organization audit API](https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/audit_logs/methods/list). Verify event availability in your organization. Map `type` to `operation`, `id` to `event_uid` and `effective_at` from Unix seconds to event time. Use the organization context for `tenant_id` and set `feed=openai_audit`.

For `api_key.created`, obtain the actor from the session user or API key principal. Use the tracking ID in the literal `api_key.created` object's `id` as `target_id`. Never include a secret. For `scim.disabled`, preserve tenant and event ID even when the actor is unavailable.

### AI-007 and AI-008 · Amazon Bedrock

Use [Bedrock CloudTrail events](https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html) for the management actions in scope. Restrict `feed=bedrock_cloudtrail` to verified `eventSource=bedrock.amazonaws.com` records. Map `eventName`, `recipientAccountId`, `awsRegion`, `eventID` and `eventTime` to operation, tenant, region, event UID and event time. Derive `outcome=accepted` from a verified successful API outcome. Check error fields and collector completeness. A missing response body is normal for these actions.

For [DeleteGuardrail](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_DeleteGuardrail.html) map `requestParameters.guardrailIdentifier` to `target_id` and preserve any version in the source. Verify parameter extraction locally. Check the final state after acceptance. [DeleteModelInvocationLoggingConfiguration](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_DeleteModelInvocationLoggingConfiguration.html) is scoped by account and region.

### AI-009 · Unapproved AI uploads

Restrict `feed=ai_casb` to AI services identified by your application catalog. Map a confirmed successful file transfer to `file_upload` and `completed`. Use the applicable tenant-aware policy at transfer time to assign `unapproved`. Unknown status stays unknown. [Cloud discovery](https://learn.microsoft.com/en-us/defender-cloud-apps/policies-cloud-discovery) can help classify applications. You also need transaction evidence from a broker or application audit trail.

### AI-010 · Single-use approvals

Resolve each confirmed execution to a grant explicitly limited to one logical call. Map the tenant-unique, non-secret ledger record ID to `target_id` and logical call ID to `request_id`. Use `agent_approvals / consume_single_use / executed`. Retain actor and tool in the ledger. Grouping only by tenant and grant allows reuse across tools and actors to surface. Duplicate receipts for a logical retry need the same call ID. Never ingest approval tokens. A reused grant outside the lookback will be missed.

### AI-011 and AI-019 · Copilot file access

Expand the accessed resources of [CopilotActivity](https://learn.microsoft.com/azure/azure-monitor/reference/tables/copilotactivity) interactions to file-level observations. Canonicalize actors and scope each file ID by drive or repository where required. Do not use a site URL alone. Use `feed=copilot_activity` and `operation=resource_access`. A file meeting both conditions may emit two separate, single-valued observations.

- **AI-011** requires `XPIADetected=true` on the specific resource. Map it to `verdict=xpia_flagged` and count unique actors per file. Keep this separate from the gateway forwarding evidence in AI-002.
- **AI-019** requires a nonempty sensitivity label and confirmed successful access. Set `verdict=sensitivity_labelled` and `outcome=success`. Failed or ambiguous resource reads stay outside the calculation. Deduplicate per actor, file and rolling 24-hour period. The latest period must contain at least 20 unique files and exceed three times the mean of the prior 13 periods with activity. Require at least seven active prior periods. Inactive periods do not enter the denominator. Plan for a full 14-day scan, measure ingestion gaps and use a separate review for cold starts. The interactive searches anchor periods to execution time. In historical replays align the time anchor with the selected end time.

### AI-012, AI-014 and AI-015 · Anthropic administration

Set `feed=anthropic_audit` and use the source event ID for `event_uid`. Validate event availability and field names with your collector. The YAML references link to the specific upstream rules used to identify these actions.

- **AI-012** requires a confirmed `claude_artifact_sharing_updated` event with an audience entry of type `anyone_with_link`. Map that value to `outcome`, the artifact ID to `target_id` and the initiator to `actor_id`. No external readership is implied.
- **AI-014** requires a successful `mcp_server_created` event and an authoritative inventory decision for that server at registration time. Set `target_id` to the stable server identity, `verdict=unapproved` only for a confirmed policy mismatch and `outcome=success`. An unavailable inventory is unknown.
- **AI-015** requires a confirmed `claude_user_role_updated` change. Resolve the preceding membership in the same organization and role scope. Map a prior ordinary role to `previous_state=nonprivileged` and a new admin, owner or membership administrator role to `outcome=privileged`. Preserve the affected user as `target_id` and the initiator separately. Omit inferred promotions where prior membership is unknown.

### AI-013 and AI-016 · Bedrock management and access

Apply the account, region and event mapping described for AI-007 and AI-008.

- **AI-013** requires `InvokeModel` events with a verified authorization denial. Normalize access-denied codes to `outcome=access_denied`. Use a stable principal as `actor_id` and a canonical model identifier as `target_id`. Verify denied records expose both. Service errors and throttling are separate outcomes.
- **AI-016** requires a successful `UpdateGuardrail` and complete adjacent configurations. Match account, region, guardrail (`target_id`), direction and specific policy control (`policy_id`). Emit `previous_state=blocking` for an enforcing prior control and `outcome=nonblocking` for monitor-only, disabled or verified removal. Never infer removal from an incomplete snapshot. The detection only covers transitions out of blocking. Review whether a changed configuration reached production.

### AI-017 · Agent skill installation

Resolve an endpoint installation receipt or confirmed inventory change to the installed skill, version and source. Map `device_id`, `target_id` and the unique receipt ID. Require `agent_endpoint / skill_install / installed` and an explicit `verdict=unapproved` from the applicable package policy. A process start, a failed install or unresolved provenance does not establish a completed unapproved installation.

### AI-018 · Ordered sign-in and Copilot interaction

Normalize successful Entra sign-ins with unresolved medium or high risk at observation time to `entra_signin / sign_in / elevated_risk / success`. Normalize Copilot interaction events to `copilot_activity / CopilotInteraction`. Both feeds must resolve to the same tenant, canonical actor and verified session ID. If a connector lacks that shared ID, supply a trusted correlation mapping before using this rule. Never substitute a username alone. Risk status can change after ingestion, so verify it during triage.

The earliest qualifying sign-in must strictly precede the latest qualifying interaction within the two-hour lookback. A matching session emits one row with `hits=1` even when it has several interactions. Near a search boundary, a sign-in outside the window will be missed. Overlap searches and deduplicate by session when appropriate.

## AI-020 through AI-050 · Field assignments

These recipes define the enrichment expected **before** searching. The SPL, XQL and KQL operate on the resulting records. Where a recipe requires comparing two systems, perform that join in the collector or a trusted normalized view. Missing inventory, policy or provenance evidence stays unknown. Feed and operation labels below are local conventions. Check each YAML file for the literal conditions.

| Rule | Feed and operation | How to produce the event |
|---|---|---|
| [AI-020](../detections/ai/AI-020.yaml) | `ai_casb` · `session` | Count authenticated sessions by application instance after an explicit unsanctioned decision. A domain lookup cannot identify a session. |
| [AI-021](../detections/ai/AI-021.yaml) | `ai_gateway` · `workspace_signin` | Use the identity broker to resolve the destination workspace owner. Count confirmed managed-user sign-ins to personal workspaces. |
| [AI-022](../detections/ai/AI-022.yaml) | `ai_endpoint` · `inference_runtime` | Resolve the signed running executable to an inference runtime in the local inventory. Use its software identity as the target. |
| [AI-023](../detections/ai/AI-023.yaml) | `ai_identity` · `oauth_consent` | Require a committed consent grant for a client classified as both AI and unapproved. Use the application ID, not display name. |
| [AI-024](../detections/ai/AI-024.yaml) | `ai_browser` · `extension` | Use the enabled extension ID as target and count distinct managed devices. Namespace the extension ID by browser ecosystem. |
| [AI-025](../detections/ai/AI-025.yaml) | `mcp_gateway` · `tool_call` | Use the server as app and count server-qualified tool IDs rejected by an authorization decision. Exclude execution errors. |
| [AI-026](../detections/ai/AI-026.yaml) | `agent_runtime` · `tool_call` | Use a server-qualified tool ID as target and the immutable tool call as request. Compare execution time with final grant expiry. |
| [AI-027](../detections/ai/AI-027.yaml) | `agent_runtime` · `tool_call` | Compare the actual canonical target resource to the authorized set for that call. Use the affected resource as target. |
| [AI-028](../detections/ai/AI-028.yaml) | `mcp_gateway` · `tool_call` | Count server-qualified executed tool IDs within one agent session. Deduplicate repeated calls to the same tool. |
| [AI-029](../detections/ai/AI-029.yaml) | `agent_runtime` · `delegate` | Use the delegating agent as actor and count receiving agent identities. Require a peer acceptance receipt and policy decision. |
| [AI-030](../detections/ai/AI-030.yaml) | `agent_runtime` · `audit_config` | Join adjacent agent configuration revisions by application. Emit disabled only after a committed transition from active monitoring. |
| [AI-031](../detections/ai/AI-031.yaml) | `ai_gateway` · `external_input` | Combine DLP verdict, policy ID, request ID and confirmed delivery to an external inference endpoint. Keep content out of logs. |
| [AI-032](../detections/ai/AI-032.yaml) | `agent_runtime` · `external_transfer` | Resolve the external recipient as target. Join the transfer receipt and restricted classification for the same tool call. |
| [AI-033](../detections/ai/AI-033.yaml) | `ai_gateway` · `response` | Join the redacted scanner verdict to the delivered response on request ID. A secret-like match may be synthetic. |
| [AI-034](../detections/ai/AI-034.yaml) | `ai_retrieval` · `document_read` | Require a resource-specific cross-tenant denial and proof the same document ID was returned. A tenant mismatch alone is insufficient. |
| [AI-035](../detections/ai/AI-035.yaml) | `ai_workspace` · `transcript_export` | Use the conversation ID as target. Confirm completed download of a sensitive conversation export, including through approved job APIs. |
| [AI-036](../detections/ai/AI-036.yaml) | `ai_meter` · `inference` | Sum measured input and output tokens once per completed inference. Set high_tokens only above the workload budget. Start testing at 32000 tokens per call and reassess locally. |
| [AI-037](../detections/ai/AI-037.yaml) | `ai_meter` · `inference` | Confirm a provider quota rejection. Deduplicate retries by logical request ID. The target is the canonical model. |
| [AI-038](../detections/ai/AI-038.yaml) | `agent_runtime` · `run` | Use a terminal agent run ID as request and verify the step-limit termination reason. Ignore intermediate limit warnings. |
| [AI-039](../detections/ai/AI-039.yaml) | `ai_meter` · `inference` | Resolve the effective spend policy and billing authorization time. Exclude prior reservations. A soft warning does not establish a hard cap. |
| [AI-040](../detections/ai/AI-040.yaml) | `ai_meter` · `inference` | Use an API principal and client application. Resolve model versions and deployment aliases to the same family ID. |
| [AI-041](../detections/ai/AI-041.yaml) | `openai_audit` · `service_account.created` | Map OpenAI service_account.created to the creating principal and the new service account ID. Keep the organization scope. |
| [AI-042](../detections/ai/AI-042.yaml) | `openai_audit` · `login.failed` | Map login.failed only when the failed login identifies a stable principal. Count distinct audit event IDs. |
| [AI-043](../detections/ai/AI-043.yaml) | `openai_audit` · `invite.sent` | Resolve invite.sent recipients to opaque IDs. Require an external affiliation from an authoritative directory. Do not retain addresses. |
| [AI-044](../detections/ai/AI-044.yaml) | `anthropic_audit` · `admin_api_key_created` | Check admin_api_key_created success in the Anthropic feed. Require a tracking ID and actor. Never ingest key material. |
| [AI-045](../detections/ai/AI-045.yaml) | `ai_identity` · `service_access` | Join effective lifecycle state at access time to a successful service access. Resolve immutable identity, reinstatement and grace period. |
| [AI-046](../detections/ai/AI-046.yaml) | `ai_registry` · `model_load` | Compare measured runtime artifact digest and trusted manifest for the same immutable release and packaging stage. Require a confirmed load. |
| [AI-047](../detections/ai/AI-047.yaml) | `ai_training` · `dataset_import` | Combine an explicit failed provenance check with admission of that dataset snapshot to a training job. Use the job ID as request. |
| [AI-048](../detections/ai/AI-048.yaml) | `mcp_registry` · `tool_definition` | Compare the active revision to the last approved definition for a server-qualified tool. Normalize metadata before comparison. |
| [AI-049](../detections/ai/AI-049.yaml) | `agent_endpoint` · `package_activate` | Resolve the activated package version to a revocation that predates activation. Use the device and exact package version as keys. |
| [AI-050](../detections/ai/AI-050.yaml) | `ai_registry` · `alias_change` | Compare an effective production alias change with approvals scoped to that release and environment. Use the model version as target. |

## Platform details

- **Splunk** — Replace the sample index and sourcetype. Ensure fields are extracted before the first `where`. Review the [stats command](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.3/search-commands/stats).
- **Cortex XSIAM** — Map a local dataset or [dataset view](https://docs-cortex.paloaltonetworks.com/r/Cortex-XSIAM/Cortex-XSIAM-3.x-Documentation/Dataset-management). Test in XQL Search first. When the scheduling interface controls the time range, use the YAML lookback there and adapt the interactive timeframe clause.
- **Microsoft Sentinel** — Map the sample custom table to a table or KQL function with the named columns. The final aggregation preserves the latest `TimeGenerated` for [scheduled analytics](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-custom). Set entity mappings, lookback and frequency locally.

The queries use a rolling lookback at execution time. For historical replay replace the relative time constraint. If your scheduler overlaps windows, deduplicate alerts by rule, group and contributing event IDs. Measure delayed arrivals and missing fields independently.
