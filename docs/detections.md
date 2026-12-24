# Detection index

**58 detections · 174 portable queries · 19 connector variants**

[First search](quickstart.md) · [Field matrix](field-matrix.md) · [Schedules](schedules.md) · [Back to the project](../README.md)

Open a rule ID for its YAML and searches. Every rule includes SPL, XQL and KQL. The connector column lists additional source-specific versions. A dash means all three platforms require a mapped source.

For a distinct count, the field in the last column identifies what to count. For an ordered pair, both events must share the grouping keys and occur in order.

## AI detections

50 rules · [Source mapping](telemetry.md)

| ID | Detection | Severity | Source | Connector | Trigger | Counted field |
|---|---|---|---|---|---|---|
| [AI-001](../detections/ai/AI-001.yaml) | Repeated prompt attack flags from one identity | Medium | Azure AI Content Safety · Prompt Shields | — | ≥3 distinct / 15 min | `request_id` |
| [AI-002](../detections/ai/AI-002.yaml) | Flagged document forwarded to a model | High | Azure AI Content Safety · Prompt Shields and gateway | — | ≥1 distinct / 10 min | `request_id` |
| [AI-003](../detections/ai/AI-003.yaml) | Repeated sensitive input blocks at an AI gateway | Medium | AI gateway · Data loss prevention | — | ≥3 distinct / 10 min | `request_id` |
| [AI-004](../detections/ai/AI-004.yaml) | Agent tool execution after an explicit denial | High | Agent runtime · Approval and execution audit | — | ≥1 distinct / 10 min | `request_id` |
| [AI-005](../detections/ai/AI-005.yaml) | Burst of OpenAI API key creation | Medium | OpenAI · Organization audit logs | Sentinel, XSIAM | ≥3 distinct / 15 min | `target_id` |
| [AI-006](../detections/ai/AI-006.yaml) | OpenAI SCIM provisioning disabled | High | OpenAI · Organization audit logs | Sentinel, XSIAM | ≥1 distinct / 15 min | `event_uid` |
| [AI-007](../detections/ai/AI-007.yaml) | Amazon Bedrock guardrail deletion accepted | High | AWS CloudTrail · Amazon Bedrock | Sentinel, XSIAM | ≥1 distinct / 15 min | `event_uid` |
| [AI-008](../detections/ai/AI-008.yaml) | Amazon Bedrock invocation logging configuration deleted | High | AWS CloudTrail · Amazon Bedrock | Sentinel, XSIAM | ≥1 distinct / 15 min | `event_uid` |
| [AI-009](../detections/ai/AI-009.yaml) | File upload to an unapproved AI application | Medium | Cloud access security broker · Application activity | — | ≥1 distinct / 15 min | `event_uid` |
| [AI-010](../detections/ai/AI-010.yaml) | Single-use agent approval consumed by multiple calls | Critical | Agent runtime · Single-use approval ledger | — | ≥2 distinct / 30 min | `request_id` |
| [AI-011](../detections/ai/AI-011.yaml) | Shared Copilot file flagged for indirect prompt injection across users | High | Microsoft 365 Copilot · Resource activity | Sentinel | ≥2 distinct / 1440 min | `actor_id` |
| [AI-012](../detections/ai/AI-012.yaml) | Claude artifact shared with anyone holding the link | High | Anthropic · Claude audit activity | Sentinel | ≥1 distinct / 15 min | `event_uid` |
| [AI-013](../detections/ai/AI-013.yaml) | Bedrock invocation denied across multiple models | Medium | AWS CloudTrail · Amazon Bedrock | Sentinel, XSIAM | ≥3 distinct / 10 min | `target_id` |
| [AI-014](../detections/ai/AI-014.yaml) | Unapproved MCP server registered in Claude | High | Anthropic · MCP registration and server inventory | — | ≥1 distinct / 15 min | `event_uid` |
| [AI-015](../detections/ai/AI-015.yaml) | Claude user promoted to a privileged role | High | Anthropic · Claude role audit and prior membership | Sentinel | ≥1 distinct / 15 min | `event_uid` |
| [AI-016](../detections/ai/AI-016.yaml) | Bedrock guardrail control changed from blocking to nonblocking | High | AWS CloudTrail · Bedrock and guardrail snapshots | — | ≥1 distinct / 15 min | `event_uid` |
| [AI-017](../detections/ai/AI-017.yaml) | AI agent skill installed from an unapproved source | High | Endpoint · Agent skill inventory and package provenance | — | ≥1 distinct / 15 min | `event_uid` |
| [AI-018](../detections/ai/AI-018.yaml) | Copilot activity after a risky sign-in in the same session | High | Microsoft Entra ID and Microsoft 365 Copilot · Session activity | — | Ordered pair / 120 min | — |
| [AI-019](../detections/ai/AI-019.yaml) | Copilot access to labelled files exceeds the user's baseline | High | Microsoft 365 Copilot · Sensitivity-labelled resource activity | Sentinel | ≥20 distinct and >3× daily mean / 1440 min | `target_id` |
| [AI-020](../detections/ai/AI-020.yaml) | Unapproved AI services used by one identity | Medium | CASB application sessions | — | ≥3 distinct / 60 min | `app_id` |
| [AI-021](../detections/ai/AI-021.yaml) | Corporate user signed in to a personal AI workspace | High | Tenant-aware AI gateway | — | ≥1 distinct / 30 min | `event_uid` |
| [AI-022](../detections/ai/AI-022.yaml) | Unapproved local inference runtime launched | Medium | Endpoint process inventory | — | ≥1 distinct / 30 min | `target_id` |
| [AI-023](../detections/ai/AI-023.yaml) | OAuth access granted to an unapproved AI app | High | Entra application consent | — | ≥1 distinct / 15 min | `event_uid` |
| [AI-024](../detections/ai/AI-024.yaml) | Unapproved AI browser assistant enabled on multiple devices | Medium | Managed browser inventory | — | ≥3 distinct / 1440 min | `device_id` |
| [AI-025](../detections/ai/AI-025.yaml) | Repeated denials across different MCP tools | High | MCP authorization audit | — | ≥5 distinct / 10 min | `target_id` |
| [AI-026](../detections/ai/AI-026.yaml) | Agent tool executed after approval expired | High | Agent execution receipts | — | ≥1 distinct / 10 min | `request_id` |
| [AI-027](../detections/ai/AI-027.yaml) | Agent tool executed for a different target than approved | High | Approval ledger and tool receipts | — | ≥1 distinct / 15 min | `request_id` |
| [AI-028](../detections/ai/AI-028.yaml) | Wide MCP tool use within a single session | Medium | MCP execution audit | — | ≥10 distinct / 15 min | `target_id` |
| [AI-029](../detections/ai/AI-029.yaml) | Agent delegated work to several unapproved peers | High | Agent delegation audit | — | ≥3 distinct / 30 min | `target_id` |
| [AI-030](../detections/ai/AI-030.yaml) | Agent monitoring disabled | High | Agent configuration history | — | ≥1 distinct / 15 min | `event_uid` |
| [AI-031](../detections/ai/AI-031.yaml) | Sensitive AI input allowed to an external service | High | Gateway DLP and delivery receipts | — | ≥1 distinct / 15 min | `request_id` |
| [AI-032](../detections/ai/AI-032.yaml) | Agent transferred restricted content to an external destination | Critical | Tool transfer audit and DLP | — | ≥1 distinct / 15 min | `request_id` |
| [AI-033](../detections/ai/AI-033.yaml) | Secret detector flagged a delivered AI response | High | AI output security gateway | — | ≥1 distinct / 15 min | `request_id` |
| [AI-034](../detections/ai/AI-034.yaml) | Retrieval returned documents across a prohibited tenant boundary | Critical | Retrieval authorization audit | — | ≥1 distinct / 15 min | `target_id` |
| [AI-035](../detections/ai/AI-035.yaml) | Bulk download of labelled AI conversation exports | High | Enterprise AI export audit | — | ≥5 distinct / 30 min | `target_id` |
| [AI-036](../detections/ai/AI-036.yaml) | Burst of high-token inference requests | Medium | Model usage accounting | — | ≥10 distinct / 10 min | `request_id` |
| [AI-037](../detections/ai/AI-037.yaml) | Sustained rate limiting against one model | Medium | AI provider quota telemetry | — | ≥20 distinct / 5 min | `request_id` |
| [AI-038](../detections/ai/AI-038.yaml) | Agent exhausted its tool step budget repeatedly | High | Agent run accounting | — | ≥4 distinct / 30 min | `request_id` |
| [AI-039](../detections/ai/AI-039.yaml) | Inference continued beyond a hard spend cap | High | AI billing and policy ledger | — | ≥3 distinct / 15 min | `request_id` |
| [AI-040](../detections/ai/AI-040.yaml) | High model diversity for one API client | Medium | Gateway inference access | — | ≥8 distinct / 15 min | `target_id` |
| [AI-041](../detections/ai/AI-041.yaml) | OpenAI service accounts provisioned in bulk | High | OpenAI organization audit | Sentinel, XSIAM | ≥4 distinct / 30 min | `target_id` |
| [AI-042](../detections/ai/AI-042.yaml) | Repeated failed sign-ins to an OpenAI organization | Medium | OpenAI organization audit | Sentinel, XSIAM | ≥8 distinct / 10 min | `event_uid` |
| [AI-043](../detections/ai/AI-043.yaml) | External identities invited into an OpenAI organization | High | OpenAI invitations and identity directory | — | ≥3 distinct / 60 min | `target_id` |
| [AI-044](../detections/ai/AI-044.yaml) | Administrative API key created in Claude | High | Anthropic organization audit | Sentinel | ≥1 distinct / 15 min | `target_id` |
| [AI-045](../detections/ai/AI-045.yaml) | Deprovisioned identity retained AI service access | Critical | AI access and identity lifecycle ledger | — | ≥1 distinct / 15 min | `event_uid` |
| [AI-046](../detections/ai/AI-046.yaml) | Model loaded despite a release digest mismatch | Critical | Model registry and runtime inventory | — | ≥1 distinct / 15 min | `event_uid` |
| [AI-047](../detections/ai/AI-047.yaml) | Unverified training input admitted to a training job | High | Dataset provenance and training audit | — | ≥1 distinct / 30 min | `request_id` |
| [AI-048](../detections/ai/AI-048.yaml) | MCP tool definition changed after approval | High | MCP inventory and client cache | — | ≥1 distinct / 30 min | `event_uid` |
| [AI-049](../detections/ai/AI-049.yaml) | Revoked agent package activated | Critical | Agent package inventory and revocation registry | — | ≥1 distinct / 15 min | `event_uid` |
| [AI-050](../detections/ai/AI-050.yaml) | Production model alias moved to an unapproved version | High | Model deployment and approval ledger | — | ≥1 distinct / 15 min | `event_uid` |

## AWS detections

8 rules · [Source mapping](aws-ocsf.md)

| ID | Detection | Severity | Source | Connector | Trigger | Counted field |
|---|---|---|---|---|---|---|
| [AWS-001](../detections/aws/AWS-001.yaml) | Security Lake subscriber and notification settings changed together | Medium | AWS CloudTrail management events · OCSF API Activity · securitylake.amazonaws.com | — | Ordered pair / 30 min | — |
| [AWS-002](../detections/aws/AWS-002.yaml) | Security Lake enrollment and active collection removed for one source | High | AWS CloudTrail management events · OCSF API Activity · securitylake.amazonaws.com | — | Ordered pair / 60 min | — |
| [AWS-003](../detections/aws/AWS-003.yaml) | Backup vault lock removal followed by recovery point lifecycle change | High | AWS CloudTrail management events · OCSF API Activity · backup.amazonaws.com | — | Ordered pair / 60 min | — |
| [AWS-004](../detections/aws/AWS-004.yaml) | Restore test selections removed from one plan | Medium | AWS CloudTrail management events · OCSF API Activity · backup.amazonaws.com | — | ≥3 distinct / 30 min | `target_id` |
| [AWS-005](../detections/aws/AWS-005.yaml) | Backup notifications removed across vaults | High | AWS CloudTrail management events · OCSF API Activity · backup.amazonaws.com | — | ≥3 distinct / 30 min | `target_id` |
| [AWS-006](../detections/aws/AWS-006.yaml) | Multiple backup legal hold cancellations requested | High | AWS CloudTrail management events · OCSF API Activity · backup.amazonaws.com | — | ≥2 distinct / 60 min | `target_id` |
| [AWS-007](../detections/aws/AWS-007.yaml) | Resolver query logging detached from multiple VPCs | High | AWS CloudTrail management events · OCSF API Activity · route53resolver.amazonaws.com | — | ≥3 distinct / 30 min | `target_id` |
| [AWS-008](../detections/aws/AWS-008.yaml) | GuardDuty malware protection plans removed in succession | High | AWS CloudTrail management events · OCSF API Activity · guardduty.amazonaws.com | — | ≥2 distinct / 30 min | `target_id` |
