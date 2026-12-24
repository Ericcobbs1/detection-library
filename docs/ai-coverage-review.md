# AI detection coverage review

23 December 2026 · Compared with the nine [original rules](detections.md#ai-detections) at `14cc3a1`

> **Release 0.2.0** implemented all ten proposals as AI-010 through AI-019. The review below records the original design decisions. See the [current validation results](validation.md).

**Start with single-use approval reuse and shared-file exposure in Copilot.** Today we can see an explicitly denied tool call execute, but two executions can each look approved. We can see a flagged document forwarded, but our result does not tell us whether it reached several people. Both gaps can be expressed by changing what we group and count.

This is a design review. The four YAML examples below are proposed logic blocks, outside the active catalog. Thresholds are starting points for testing. The feed names and status labels are local mappings. No additional data collection, scheduling or deployment is implied.

## Scope and overlap

I compared event predicates, grouping keys, outcomes and time windows in selected public rules and hunts in Splunk Security Content, Microsoft Sentinel, Elastic Detection Rules and SigmaHQ. Links pin the reviewed versions. The sample is selective. It cannot establish global novelty or the contents of proprietary detection packs.

| Current coverage | Closest public evidence | Decision |
|---|---|---|
| AI-001 · repeated prompt flags | [Sentinel jailbreak flag](https://github.com/Azure/Azure-Sentinel/blob/1197ac863c4817cbce8a0ba34d2fbe64cfcc0638/Solutions/Microsoft%20Copilot/Analytic%20Rules/CopilotJailbreakAttempt.yaml) and [Splunk MCP text matching](https://github.com/splunk/security_content/blob/f6a6e4210c8d88053c8a3d9c0fcadb25db1213ba/detections/application/mcp_prompt_injection.yml) | Same broad risk, different inputs. Add a Copilot mapping where appropriate. Avoid duplicating the rule for each vendor. |
| AI-002 · flagged document forwarded | [Sentinel shared-file hunt](https://github.com/Azure/Azure-Sentinel/blob/1197ac863c4817cbce8a0ba34d2fbe64cfcc0638/Hunting%20Queries/CopilotActivity/CopilotCrossPromptInjectionPoisonedFile.yaml) | Our rule requires forwarding evidence. The hunt measures exposure across people. Keep those questions separate. |
| AI-003 · blocked sensitive input | [Sentinel labelled file access](https://github.com/Azure/Azure-Sentinel/blob/1197ac863c4817cbce8a0ba34d2fbe64cfcc0638/Hunting%20Queries/CopilotActivity/CopilotLabelledFileAccessAboveBaseline.yaml) | Reading a protected file and submitting sensitive input are different stages. Add access monitoring. |
| AI-004 · tool execution despite denial | [Elastic MCP tool diversity](https://github.com/elastic/detection-rules/blob/ac02ecf0d4129ee9aacb4d547982ae06c8d5435a/rules/integrations/openai_chatgpt_enterprise/collection_openai_chatgpt_enterprise_high_codex_mcp_tool_diversity.toml) | Counting different tools reveals breadth. Approval reuse reveals a control failure. Neither is answered by a denial filter. |
| AI-005 and AI-006 · key bursts and SCIM shutdown | [Elastic privileged role changes](https://github.com/elastic/detection-rules/blob/ac02ecf0d4129ee9aacb4d547982ae06c8d5435a/rules/integrations/anthropic/persistence_anthropic_admin_role_assigned_to_user.toml) | Related administration events. A privilege change can occur without a new key or a SCIM event. |
| AI-007 and AI-008 · Bedrock deletions | Splunk [guardrail removal](https://github.com/splunk/security_content/blob/f6a6e4210c8d88053c8a3d9c0fcadb25db1213ba/detections/cloud/aws_bedrock_delete_guardrails.yml) and [logging removal](https://github.com/splunk/security_content/blob/f6a6e4210c8d88053c8a3d9c0fcadb25db1213ba/detections/cloud/aws_bedrock_delete_model_invocation_logging_configuration.yml) | Close matches. Keep the current success checks. Avoid two more deletion rules for the same actions. |
| AI-009 · file upload to an unapproved app | [Elastic public artifact sharing](https://github.com/elastic/detection-rules/blob/ac02ecf0d4129ee9aacb4d547982ae06c8d5435a/rules/integrations/anthropic/exfiltration_anthropic_artifact_shared_publicly.toml) | An approved AI service can publish work externally without an upload to an unapproved service. |

## Four candidates for the current YAML generator

### 1. One single-use approval authorizes multiple executed calls

**Why first** — This catches reuse even if every receipt says approved. I found no equivalent condition in the sampled rules. [OWASP’s agent guidance](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html) recommends binding approval to an exact action and guarding against replay.

**Mapping** — Use the agent approval ledger joined to execution receipts. In this feed the audited object (`target_id`) is a tenant-unique, non-secret approval record ID. Use the executed logical call ID as `request_id`. Include only grants explicitly limited to a single call. Exclude batched authorizations. Never store the approval token. Retain actor and tool in the source for investigation. Grouping across actors and tools catches use by a different agent.

```yaml
logic:
  window_minutes: 30
  where: {feed: agent_approvals, operation: consume_single_use, outcome: executed}
  group_by: [tenant_id, target_id]
  distinct_by: request_id
  threshold: 2
```

**Test** — Two completed calls with different IDs on one approval should match. Re-delivery of one receipt, a rejected second call or two independent approvals should stay quiet. Verify the approval lifetime. A 30-minute window misses reuse farther apart.

### 2. The same flagged Copilot file reaches multiple users

**Why** — A single file can affect a team. Group by file so an analyst can start with one document and identify affected users. The [Microsoft hunt](https://github.com/Azure/Azure-Sentinel/blob/1197ac863c4817cbce8a0ba34d2fbe64cfcc0638/Hunting%20Queries/CopilotActivity/CopilotCrossPromptInjectionPoisonedFile.yaml) looks over seven days and uses the user count in severity. This proposal uses a shorter window and requires two distinct users.

**Mapping** — Expand accessed resources from [CopilotActivity](https://learn.microsoft.com/azure/azure-monitor/reference/tables/copilotactivity) interactions. Require `XPIADetected=true` on that resource. Scope the stable file identifier by tenant and repository or drive as required. Never group on a shared site URL alone. Use a canonical user ID. No prompt or file body is needed.

```yaml
logic:
  window_minutes: 1440
  where: {feed: copilot_activity, operation: resource_access, verdict: xpia_flagged}
  group_by: [tenant_id, target_id]
  distinct_by: actor_id
  threshold: 2
```

**Test** — Two people accessing one flagged file should match. Ten reads by one person or two files on the same site should stay quiet. Check for approved simulation material. A flag does not prove the model followed the instruction.

### 3. Claude artifact shared with anyone holding the link

**Why** — AI-009 misses sharing from an approved platform. [Elastic’s rule](https://github.com/elastic/detection-rules/blob/ac02ecf0d4129ee9aacb4d547982ae06c8d5435a/rules/integrations/anthropic/exfiltration_anthropic_artifact_shared_publicly.toml) checks the resulting audience of an artifact sharing update.

**Mapping** — From Anthropic audit data, require a confirmed sharing update with `anyone_with_link` in the resulting audience. Set `target_id` to the artifact identifier. If the feed lacks a reliable artifact ID, resolve the mapping before enabling. A public audience alone does not prove an external view.

```yaml
logic:
  window_minutes: 15
  where: {feed: anthropic_audit, operation: claude_artifact_sharing_updated, outcome: anyone_with_link}
  group_by: [tenant_id, actor_id, target_id]
  distinct_by: event_uid
  threshold: 1
```

**Test** — A confirmed public-link update should match. Restricted audiences and failed changes should stay quiet. Review authorized publishing workflows and repeated edits to already-public artifacts.

### 4. Bedrock invocation denied across several models

**Why** — [Splunk’s rule](https://github.com/splunk/security_content/blob/f6a6e4210c8d88053c8a3d9c0fcadb25db1213ba/detections/cloud/aws_bedrock_invoke_model_access_denied.yml) looks for denied invocations. Counting different models separates one broken retry loop from broader access attempts.

**Mapping** — Limit [CloudTrail](https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html) to Bedrock `InvokeModel` access denials. Map verified access-denial codes to the local outcome. Require a stable principal and canonical model identifier in `target_id`. Confirm model IDs survive extraction on failed calls. Separate throttling, service errors and authentication failures.

```yaml
logic:
  window_minutes: 10
  where: {feed: bedrock_cloudtrail, operation: InvokeModel, outcome: access_denied}
  group_by: [tenant_id, region_id, actor_id]
  distinct_by: target_id
  threshold: 3
```

**Test** — Denials across three models for one principal and region should match. Repeated denials for one model should stay quiet. Check deployment tests, fallback routing and model entitlement changes before escalating.

## Six more candidates

| Candidate | Evidence and design choice | Implementation cost |
|---|---|---|
| [New Anthropic MCP server](https://github.com/elastic/detection-rules/blob/ac02ecf0d4129ee9aacb4d547982ae06c8d5435a/rules/integrations/anthropic/persistence_anthropic_mcp_server_created.toml) outside the approved inventory | Compare a successful registration with the server inventory at event time. Treat a missing inventory as unknown. | Existing YAML after inventory enrichment |
| [Claude administrator promotion](https://github.com/elastic/detection-rules/blob/ac02ecf0d4129ee9aacb4d547982ae06c8d5435a/rules/integrations/anthropic/persistence_anthropic_admin_role_assigned_to_user.toml) | Compare old and new roles, then identify promotions into privileged access. Exclude no-op updates and authorized bootstrap activity. | Existing YAML after role classification |
| [Bedrock guardrail update](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/cloud/aws/cloudtrail/aws_cloudtrail_bedrock_guardrail_updated.yml) that reduces protection | Compare the previous and new effective safeguards. A routine update event by itself cannot prove weaker protection. | Requires versioned configuration snapshots |
| [Agent skill installation](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_node_new_agent_skills_installed.yml) from an unapproved source | Correlate endpoint installation activity with package identity, completion and approved source records. The Sigma rule observes the installation command. | Requires endpoint and package enrichment |
| [Risky sign-in followed by Copilot use](https://github.com/Azure/Azure-Sentinel/blob/1197ac863c4817cbce8a0ba34d2fbe64cfcc0638/Hunting%20Queries/MultipleDataSources/CopilotUseAfterRiskySignIn.yaml) | Match a successful, unresolved risky sign-in with later activity in the same tenant. Prefer a session match where available. Test reversed order and parallel sessions. | Add ordered correlation or prejoin identity and Copilot records |
| [Unusual access to sensitivity-labelled files through Copilot](https://github.com/Azure/Azure-Sentinel/blob/1197ac863c4817cbce8a0ba34d2fbe64cfcc0638/Hunting%20Queries/CopilotActivity/CopilotLabelledFileAccessAboveBaseline.yaml) | Compare unique labelled files read by a user with personal history. Handle cold starts and approved bulk reviews separately. | Add a historical baseline or maintain a separate summary |

## What was checked

All four proposed logic blocks passed local schema and synthetic checks for the threshold, duplicate events, missing distinct IDs, expired records, mismatched filters and separate groups. The generator rendered 12 queries. The XQL subset parser reconstructed each proposed rule, and the Microsoft Kusto language service returned zero diagnostics against a typed sample table for each KQL query. No proposal was executed in a live SIEM. SPL was rendered only.

## Release criteria

For each selected candidate, document the source mapping and required joins, add a positive example plus duplicate, missing-field, cross-tenant and benign cases, and regenerate all three queries. Verify platform syntax independently. A clean local render cannot establish source availability or execution in a SIEM. Start as an experimental hunt and measure alert volume before scheduling.
