# Sentinel and Cortex XSIAM field review

The initial connector review covered the AI rules in 0.4.0. The 0.6.0 counts below include the AWS rules. These use the [AWS OCSF mapping](aws-ocsf.md) on all three platforms.

[Current field matrix](field-matrix.md) · [Required enrichment](telemetry.md) · [Source columns](../profiles/schemas.json) · [Connector projections](../profiles/connectors.yaml)

Portable queries use project-defined fields. Some AI rules include a second option that reads a documented connector schema. No table, dataset or collector has been installed. A working query can still return no results when fields are absent, blank or mapped differently.

| Platform | Mapped templates | Additional connector variants | Rules requiring a mapped source |
|---|---:|---:|---:|
| Microsoft Sentinel | 58 | 12 | 46 |
| Cortex XSIAM | 58 | 7 | 51 |

### Choose the right query

1. Select a platform in the catalog. The **Query source** selector appears on rules with connector variants. Review the source note and select the mapped option if the conditions do not hold. The **Connector availability** filter limits the list to available adapters.
2. In the exported files use `dist/sentinel-connectors` or `dist/xsiam-connectors` for the corresponding connector. Each YAML definition also includes its variants under `connector_queries`. The original paths `dist/sentinel` and `dist/xsiam` and the YAML `queries` keys retain the shared contract.
3. Run the matching source check under `dist/sentinel-checks` or `dist/xsiam-checks` in your own authorized workspace. KQL projects the required columns and returns their schema. XQL counts populated fields in the last hour. Zero events are inconclusive. A missing-field error, a type conflict or a null-only field warrants investigation. Run a controlled example and inspect nested keys before scheduling. Checks never run automatically.

### Mapping requirements for all 50 rules

**Sentinel.** `AiAudit_CL` is an example [custom Log Analytics table](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/create-custom-table). Configure `TimeGenerated` as the source event time and map the exact, case-sensitive custom columns as scalar strings. The suffix alone does not create a connector. Do not substitute the built-in workspace `TenantId` for a customer organization. The final aggregation preserves `TimeGenerated` for [scheduled analytics](https://learn.microsoft.com/azure/sentinel/detect-threats-custom).

**Cortex XSIAM.** `ai_audit` denotes a user-provided dataset or [dataset view](https://docs-cortex.paloaltonetworks.com/r/Cortex-XSIAM/Cortex-XSIAM-3.x-Documentation/Dataset-management). Map scalar fields before aggregation and retain event time as `_time`. Run searches in XQL Search. A dataset view can provide the input projection, while the aggregation belongs in the consuming search. These are dataset queries. XDM fields and raw collector columns are different namespaces.

### Amazon Bedrock · AI-007, AI-008, AI-013

| Role | [Sentinel AWSCloudTrail](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/awscloudtrail) | [Cortex amazon_aws_raw](https://github.com/demisto/content/blob/390f23164a81ea1b0042f2ad7465a82001e4576f/Packs/AWS-CloudTrail/ModelingRules/AWSCloudTrail/AWSCloudTrail_schema.json) |
|---|---|---|
| Service and action | EventSource, EventName | eventSource, eventName and _log_type = Cloud Audit Log |
| Receiving account | RecipientAccountId | recipientAccountId |
| Region and unique event | AWSRegion, AwsEventId | awsRegion, eventID |
| Outcome | ErrorCode, ErrorMessage | errorCode, errorMessage |
| JSON payload | RequestParameters | requestParameters |
| Calling role or principal | SessionIssuerArn, UserIdentityArn | userIdentity.sessionContext.sessionIssuer.arn, userIdentity.arn |

The Cortex [modeling example](https://github.com/demisto/content/blob/390f23164a81ea1b0042f2ad7465a82001e4576f/Packs/AWS-CloudTrail/ModelingRules/AWSCloudTrail/AWSCloudTrail.xif) uses `eventId`. The raw schema spells it `eventID`, which the XQL adapter uses. Confirm the collector version. For AI-007 extract `guardrailIdentifier` and for AI-013 extract `modelId` from [request parameters](https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html). Verify their presence on denied events. The role ARN collapses assumed-role sessions where available. Model aliases require prior normalization. Missing error fields on incomplete records cannot establish a successful deletion. Check collector completeness before relying on the no-error test.

### Microsoft 365 Copilot · AI-011 and AI-019

The [CopilotActivity schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/copilotactivity) identifies `OrganizationId` as the organization and `TenantId` as the workspace. Use `ActorUserId` and expand `LLMEventData.AccessedResources`. The [Purview activity reference](https://learn.microsoft.com/en-us/purview/audit-copilot) describes resource-level IDs, actions, status, type, sensitivity labels and XPIA flags. A dynamic column can pass a syntax check even if a nested key is absent.

AI-011 tests the flag on each individual file. AI-019 requires a successful read and a label on that same file. The adapters use an explicit file-type list. Extend it after inspecting your feed. They prefer SharePoint list item identity and fall back to resource ID. Require unique IDs across the organization or namespace by drive in the mapped version. The historical query requires 14 days of data.

**AI-018 still needs enrichment.** [SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs) exposes `AADTenantId`, `UserId`, `SessionId`, `ResultType`, `RiskState` and `RiskLevelDuringSignIn`. A successful result uses code 0. Require medium or high risk and an unresolved state. CopilotActivity has no documented equivalent top-level session column. Require a verified session bridge. A user name, IP or conversation ID alone cannot establish the same session. The Cortex [Entra model](https://github.com/demisto/content/blob/390f23164a81ea1b0042f2ad7465a82001e4576f/Packs/MicrosoftEntraID/ModelingRules/MicrosoftEntraID/MicrosoftEntraID.xif) also needs a trusted Copilot-side session mapping.

### OpenAI organization audit · AI-005, AI-006, AI-041, AI-042

**Organization scope is conditional.** Neither source below guarantees an organization ID on every event. Enable the connector variant only if there is a stable one-to-one assignment between the collector name and an organization. If names are shared, rotated, missing or reused, supply a trusted `tenant_id` through the mapped template. A project ID alone would change organization-wide counting.

- Sentinel's [OpenAI connector table](https://github.com/Azure/Azure-Sentinel/blob/1197ac863c4817cbce8a0ba34d2fbe64cfcc0638/Solutions/OpenAI/Data%20Connectors/OpenAI_CCP/OpenAIAuditLogs_Table.json) and [data collection rule](https://github.com/Azure/Azure-Sentinel/blob/1197ac863c4817cbce8a0ba34d2fbe64cfcc0638/Solutions/OpenAI/Data%20Connectors/OpenAI_CCP/OpenAI_DCR.json) expose `EventType`, `Id`, `EffectiveAt`, `ActorSession`, `ActorApiKey`, `EventDetails` and `ConnectorName`. Check that the connector populated effective time. For created keys and service accounts confirm that the nested event detail ID or direct detail ID is the created object ID. Comparing an event ID instead would count the wrong thing.
- Cortex's [OpenAI schema](https://github.com/demisto/content/blob/390f23164a81ea1b0042f2ad7465a82001e4576f/Packs/OpenAI/ModelingRules/OpenAIModelingRules/OpenAIModelingRules_schema.json) and [modeling rules](https://github.com/demisto/content/blob/390f23164a81ea1b0042f2ad7465a82001e4576f/Packs/OpenAI/ModelingRules/OpenAIModelingRules/OpenAIModelingRules.xif) use `openai_admin_audit_raw`, `type`, `id` and JSON strings `actor`, `api_key_created` and `service_account_created`. The [collector](https://github.com/demisto/content/blob/390f23164a81ea1b0042f2ad7465a82001e4576f/Packs/ApiModules/Scripts/OpenAiChatGPTApiModule/OpenAiChatGPTApiModule.py) derives `_time` from effective time. The [collector metadata example](https://github.com/demisto/content/blob/390f23164a81ea1b0042f2ad7465a82001e4576f/Packs/MicrosoftIntune/ModelingRules/MicrosoftIntune_1_3/MicrosoftIntune_1_3.xif) demonstrates `_collector_name` on another raw dataset. That metadata is **not guaranteed by the OpenAI payload schema**. Verify availability locally before using the conditional query.
- A failed login without a stable session user ID is excluded. Actor credentials and created key IDs are distinct. Never ingest secret values. AI-043 also needs an affiliation directory and canonical recipient IDs.

### Anthropic Claude · AI-012, AI-015, AI-044

The [BlueVoyant Claude Compliance table](https://github.com/Azure/Azure-Sentinel/blob/1197ac863c4817cbce8a0ba34d2fbe64cfcc0638/Solutions/BlueVoyant%20Anthropic%20ClaudeCompliance/Data%20Connectors/BlueVoyantAnthropicClaudeCompliance_CCF/BlueVoyantAnthropicClaudeCompliance_Table.json) uses `type_CF`, `id_CF` and `organization_id`. It is a specific optional Sentinel connector. Verify the [activity payloads](https://platform.claude.com/docs/en/api/compliance/activities/list) in your environment.

- AI-012 expands `audience` and checks each recipient type before grouping by artifact. Require a confirmed actor and artifact.
- AI-015 observes a change from a recognized ordinary role to a privileged role. The connector describes `user_email` as the affected member. The top-level `user_id` can refer to the administrator. The query emits an organization-scoped pseudonym for the affected member. Treat it as sensitive and use directory IDs instead when available. Confirm local role spellings, including custom roles.
- AI-044 uses the created `admin_api_key_id` and the actor's user or service account ID. It excludes unresolved actors.
- The Cortex [Claude schema](https://github.com/demisto/content/blob/390f23164a81ea1b0042f2ad7465a82001e4576f/Packs/AnthropicClaude/ModelingRules/AnthropicClaudeModelingRules/AnthropicClaudeModelingRules_schema.json) documents basic event metadata, with insufficient guaranteed fields for the audience, prior role and key identity required here. Keep mapped queries unless those extra fields are confirmed. AI-014 additionally requires an inventory decision.

### Remaining custom sources

The [per-rule matrix](field-matrix.md) and [source recipes](telemetry.md) specify all inputs. Gateway policy decisions, agent grants, classification and transfer receipts, package approvals and model integrity states must come from the systems making those decisions. Even when [ASimAgentEventLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/asimagenteventlogs) exposes token counts or model names, a billing policy, actor, application and run outcome may be missing. The sample OpenAI connector's alternate chat-completion stream does not establish every one of those facts. Avoid inventing defaults or treating missing data as a pass.

### Validation boundary

The field tests compare query identifiers with the checked-in schema inventory. Kusto analysis uses typed, empty input tables for the documented columns. The XQL tests check exact column names and aggregation structure locally. No live Sentinel or XSIAM workspace was queried. Nested JSON shapes, collector metadata, success semantics, data population and platform runtime behavior require local confirmation.
