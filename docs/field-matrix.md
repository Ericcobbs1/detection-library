# Field review by detection

Each connector column names an optional source query shipped with the rule. Mapped means a custom source is required. Read the [connector prerequisites](field-review.md) before use.

Every mapped search uses the listed scalar strings plus `TimeGenerated` in Sentinel or `_time` in XSIAM. Conditional columns are listed in the [schema inventory](../profiles/schemas.json).

| Rule | Sentinel | XSIAM | Mapped inputs |
|---|---|---|---|
| [AI-001](../detections/ai/AI-001.yaml) | Mapped | Mapped | actor_id, app_id, feed, operation, request_id, tenant_id, verdict |
| [AI-002](../detections/ai/AI-002.yaml) | Mapped | Mapped | app_id, feed, operation, outcome, request_id, target_id, tenant_id, verdict |
| [AI-003](../detections/ai/AI-003.yaml) | Mapped | Mapped | actor_id, app_id, feed, operation, outcome, policy_id, request_id, tenant_id, verdict |
| [AI-004](../detections/ai/AI-004.yaml) | Mapped | Mapped | actor_id, app_id, feed, operation, outcome, request_id, target_id, tenant_id, verdict |
| [AI-005](../detections/ai/AI-005.yaml) | OpenAIAuditLogs_CL | openai_admin_audit_raw | actor_id, feed, operation, target_id, tenant_id |
| [AI-006](../detections/ai/AI-006.yaml) | OpenAIAuditLogs_CL | openai_admin_audit_raw | event_uid, feed, operation, tenant_id |
| [AI-007](../detections/ai/AI-007.yaml) | AWSCloudTrail | amazon_aws_raw | event_uid, feed, operation, outcome, region_id, target_id, tenant_id |
| [AI-008](../detections/ai/AI-008.yaml) | AWSCloudTrail | amazon_aws_raw | event_uid, feed, operation, outcome, region_id, tenant_id |
| [AI-009](../detections/ai/AI-009.yaml) | Mapped | Mapped | actor_id, app_id, event_uid, feed, operation, outcome, tenant_id, verdict |
| [AI-010](../detections/ai/AI-010.yaml) | Mapped | Mapped | feed, operation, outcome, request_id, target_id, tenant_id |
| [AI-011](../detections/ai/AI-011.yaml) | CopilotActivity | Mapped | actor_id, feed, operation, target_id, tenant_id, verdict |
| [AI-012](../detections/ai/AI-012.yaml) | BV_ClaudeCompliance_ComplianceActivities_CL | Mapped | actor_id, event_uid, feed, operation, outcome, target_id, tenant_id |
| [AI-013](../detections/ai/AI-013.yaml) | AWSCloudTrail | amazon_aws_raw | actor_id, feed, operation, outcome, region_id, target_id, tenant_id |
| [AI-014](../detections/ai/AI-014.yaml) | Mapped | Mapped | event_uid, feed, operation, outcome, target_id, tenant_id, verdict |
| [AI-015](../detections/ai/AI-015.yaml) | BV_ClaudeCompliance_ComplianceActivities_CL | Mapped | event_uid, feed, operation, outcome, previous_state, target_id, tenant_id |
| [AI-016](../detections/ai/AI-016.yaml) | Mapped | Mapped | event_uid, feed, operation, outcome, policy_id, previous_state, region_id, target_id, tenant_id |
| [AI-017](../detections/ai/AI-017.yaml) | Mapped | Mapped | device_id, event_uid, feed, operation, outcome, target_id, tenant_id, verdict |
| [AI-018](../detections/ai/AI-018.yaml) | Mapped | Mapped | actor_id, feed, operation, outcome, session_id, tenant_id, verdict |
| [AI-019](../detections/ai/AI-019.yaml) | CopilotActivity | Mapped | actor_id, feed, operation, outcome, target_id, tenant_id, verdict |
| [AI-020](../detections/ai/AI-020.yaml) | Mapped | Mapped | actor_id, app_id, feed, operation, outcome, tenant_id, verdict |
| [AI-021](../detections/ai/AI-021.yaml) | Mapped | Mapped | actor_id, app_id, event_uid, feed, operation, outcome, tenant_id, verdict |
| [AI-022](../detections/ai/AI-022.yaml) | Mapped | Mapped | actor_id, device_id, feed, operation, outcome, target_id, tenant_id, verdict |
| [AI-023](../detections/ai/AI-023.yaml) | Mapped | Mapped | actor_id, app_id, event_uid, feed, operation, outcome, tenant_id, verdict |
| [AI-024](../detections/ai/AI-024.yaml) | Mapped | Mapped | device_id, feed, operation, outcome, target_id, tenant_id, verdict |
| [AI-025](../detections/ai/AI-025.yaml) | Mapped | Mapped | actor_id, app_id, feed, operation, outcome, target_id, tenant_id |
| [AI-026](../detections/ai/AI-026.yaml) | Mapped | Mapped | actor_id, app_id, feed, operation, outcome, request_id, target_id, tenant_id, verdict |
| [AI-027](../detections/ai/AI-027.yaml) | Mapped | Mapped | actor_id, app_id, feed, operation, outcome, request_id, target_id, tenant_id, verdict |
| [AI-028](../detections/ai/AI-028.yaml) | Mapped | Mapped | actor_id, feed, operation, outcome, session_id, target_id, tenant_id |
| [AI-029](../detections/ai/AI-029.yaml) | Mapped | Mapped | actor_id, app_id, feed, operation, outcome, target_id, tenant_id, verdict |
| [AI-030](../detections/ai/AI-030.yaml) | Mapped | Mapped | app_id, event_uid, feed, operation, outcome, tenant_id |
| [AI-031](../detections/ai/AI-031.yaml) | Mapped | Mapped | actor_id, app_id, feed, operation, outcome, policy_id, request_id, tenant_id, verdict |
| [AI-032](../detections/ai/AI-032.yaml) | Mapped | Mapped | actor_id, app_id, feed, operation, outcome, request_id, target_id, tenant_id, verdict |
| [AI-033](../detections/ai/AI-033.yaml) | Mapped | Mapped | actor_id, app_id, feed, operation, outcome, request_id, tenant_id, verdict |
| [AI-034](../detections/ai/AI-034.yaml) | Mapped | Mapped | actor_id, app_id, feed, operation, outcome, target_id, tenant_id, verdict |
| [AI-035](../detections/ai/AI-035.yaml) | Mapped | Mapped | actor_id, app_id, feed, operation, outcome, target_id, tenant_id, verdict |
| [AI-036](../detections/ai/AI-036.yaml) | Mapped | Mapped | actor_id, app_id, feed, operation, outcome, request_id, tenant_id, verdict |
| [AI-037](../detections/ai/AI-037.yaml) | Mapped | Mapped | actor_id, app_id, feed, operation, outcome, request_id, target_id, tenant_id |
| [AI-038](../detections/ai/AI-038.yaml) | Mapped | Mapped | actor_id, app_id, feed, operation, outcome, request_id, tenant_id |
| [AI-039](../detections/ai/AI-039.yaml) | Mapped | Mapped | app_id, feed, operation, outcome, policy_id, request_id, tenant_id, verdict |
| [AI-040](../detections/ai/AI-040.yaml) | Mapped | Mapped | actor_id, app_id, feed, operation, outcome, target_id, tenant_id |
| [AI-041](../detections/ai/AI-041.yaml) | OpenAIAuditLogs_CL | openai_admin_audit_raw | actor_id, feed, operation, target_id, tenant_id |
| [AI-042](../detections/ai/AI-042.yaml) | OpenAIAuditLogs_CL | openai_admin_audit_raw | actor_id, event_uid, feed, operation, tenant_id |
| [AI-043](../detections/ai/AI-043.yaml) | Mapped | Mapped | actor_id, feed, operation, target_id, tenant_id, verdict |
| [AI-044](../detections/ai/AI-044.yaml) | BV_ClaudeCompliance_ComplianceActivities_CL | Mapped | actor_id, feed, operation, outcome, target_id, tenant_id |
| [AI-045](../detections/ai/AI-045.yaml) | Mapped | Mapped | actor_id, app_id, event_uid, feed, operation, outcome, tenant_id, verdict |
| [AI-046](../detections/ai/AI-046.yaml) | Mapped | Mapped | app_id, event_uid, feed, operation, outcome, target_id, tenant_id, verdict |
| [AI-047](../detections/ai/AI-047.yaml) | Mapped | Mapped | app_id, feed, operation, outcome, request_id, target_id, tenant_id, verdict |
| [AI-048](../detections/ai/AI-048.yaml) | Mapped | Mapped | app_id, event_uid, feed, operation, outcome, target_id, tenant_id, verdict |
| [AI-049](../detections/ai/AI-049.yaml) | Mapped | Mapped | device_id, event_uid, feed, operation, outcome, target_id, tenant_id, verdict |
| [AI-050](../detections/ai/AI-050.yaml) | Mapped | Mapped | app_id, event_uid, feed, operation, outcome, target_id, tenant_id, verdict |
| [AWS-001](../detections/aws/AWS-001.yaml) | Mapped | Mapped | actor_id, feed, operation, outcome, region_id, target_id, tenant_id |
| [AWS-002](../detections/aws/AWS-002.yaml) | Mapped | Mapped | actor_id, feed, operation, outcome, region_id, target_id, tenant_id |
| [AWS-003](../detections/aws/AWS-003.yaml) | Mapped | Mapped | actor_id, feed, operation, outcome, region_id, target_id, tenant_id |
| [AWS-004](../detections/aws/AWS-004.yaml) | Mapped | Mapped | actor_id, feed, operation, outcome, policy_id, region_id, target_id, tenant_id |
| [AWS-005](../detections/aws/AWS-005.yaml) | Mapped | Mapped | actor_id, feed, operation, outcome, region_id, target_id, tenant_id |
| [AWS-006](../detections/aws/AWS-006.yaml) | Mapped | Mapped | actor_id, feed, operation, outcome, region_id, target_id, tenant_id |
| [AWS-007](../detections/aws/AWS-007.yaml) | Mapped | Mapped | actor_id, feed, operation, outcome, policy_id, region_id, target_id, tenant_id |
| [AWS-008](../detections/aws/AWS-008.yaml) | Mapped | Mapped | actor_id, feed, operation, outcome, region_id, target_id, tenant_id |
