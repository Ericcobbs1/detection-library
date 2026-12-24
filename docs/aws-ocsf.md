# AWS CloudTrail detections with OCSF

Eight experimental rules cover Amazon Security Lake, AWS Backup, Route 53 Resolver and GuardDuty. Search for `AWS-` in the [offline catalog](../catalog.html#AWS-001). Each detection ships as YAML with SPL, XQL and KQL, a synthetic Splunk replay, triage guidance and a disabled schedule.

## Public coverage review · 23 December 2026

We searched indexed default branches of [Splunk](https://github.com/splunk/security_content/tree/f6a6e4210c8d88053c8a3d9c0fcadb25db1213ba), [SigmaHQ](https://github.com/SigmaHQ/sigma/tree/7e5653f48a85fd2e12f79f2ead7451776e49dce0), [Elastic](https://github.com/elastic/detection-rules/tree/ac02ecf0d4129ee9aacb4d547982ae06c8d5435a), [Panther](https://github.com/panther-labs/panther-analysis/tree/18dd7fcd821a5f3547f4ac9358e29e9142437f11), [Microsoft Sentinel](https://github.com/Azure/Azure-Sentinel/tree/1197ac863c4817cbce8a0ba34d2fbe64cfcc0638) and [Google SecOps](https://github.com/chronicle/detection-rules/tree/fb48a4439740901c3b593dcc6a7797a2691bc639). Links identify revisions returned by a positive control search for `DeleteTrail`. We also searched the web for the operations with detection and SIEM terms.

For each row the operation in the second column had no indexed match in those six projects. To repeat, search each repository for the literal action, then compare stage order, resource scope and counting keys. Search indexes can miss wildcard logic, aliases, forks and new content. Public uniqueness cannot be established from these checks.

| Rule | Distinguishing action | Condition within one account and actor |
|---|---|---|
| [AWS-001](../detections/aws/AWS-001.yaml) | [UpdateSubscriberNotification](https://docs.aws.amazon.com/security-lake/latest/APIReference/API_UpdateSubscriberNotification.html) | After [UpdateSubscriber](https://docs.aws.amazon.com/security-lake/latest/APIReference/API_UpdateSubscriber.html) on the same subscriber and region in 30 minutes |
| [AWS-002](../detections/aws/AWS-002.yaml) | [DeleteDataLakeOrganizationConfiguration](https://docs.aws.amazon.com/security-lake/latest/APIReference/API_DeleteDataLakeOrganizationConfiguration.html) | Followed by [DeleteAwsLogSource](https://docs.aws.amazon.com/security-lake/latest/APIReference/API_DeleteAwsLogSource.html) for the same source name and affected region in 60 minutes |
| [AWS-003](../detections/aws/AWS-003.yaml) | [UpdateRecoveryPointLifecycle](https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_UpdateRecoveryPointLifecycle.html) | After [DeleteBackupVaultLockConfiguration](https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_DeleteBackupVaultLockConfiguration.html) on the same regional vault in 60 minutes |
| [AWS-004](../detections/aws/AWS-004.yaml) | [DeleteRestoreTestingSelection](https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_DeleteRestoreTestingSelection.html) | Three distinct selection names within one regional restore testing plan in 30 minutes |
| [AWS-005](../detections/aws/AWS-005.yaml) | [DeleteBackupVaultNotifications](https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_DeleteBackupVaultNotifications.html) | Three distinct vault names in one region in 30 minutes |
| [AWS-006](../detections/aws/AWS-006.yaml) | [CancelLegalHold](https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_CancelLegalHold.html) | Two distinct hold IDs in one region in 60 minutes |
| [AWS-007](../detections/aws/AWS-007.yaml) | [DisassociateResolverQueryLogConfig](https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_DisassociateResolverQueryLogConfig.html) | Three distinct VPC IDs on one regional logging configuration in 30 minutes |
| [AWS-008](../detections/aws/AWS-008.yaml) | [DeleteMalwareProtectionPlan](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_DeleteMalwareProtectionPlan.html) | Two distinct plan IDs in one region in 30 minutes |

[Elastic already covers vault deletion or lock removal](https://github.com/elastic/detection-rules/blob/ac02ecf0d4129ee9aacb4d547982ae06c8d5435a/rules/integrations/aws/impact_backup_vault_deleted_or_lock_removed.toml). AWS-003 requires the later lifecycle edit. Confirm that retention actually decreased. Changes can also extend protection.

## Map the input

Read [Security Lake CloudTrail source version 2 examples](https://docs.aws.amazon.com/security-lake/latest/userguide/cloudtrail-query-examples-sourceversion2.html) and the [OCSF API Activity class](https://github.com/ocsf/ocsf-schema/blob/5c74dbc7fc2d32ba17b57af073c66e86cdb6f54e/events/application/api_activity.json). The checked-out schema is 1.11.0-dev. Check which version and optional fields your provider actually emits. The mapper processes nested JSON records exported from a trusted CloudTrail management feed. Convert Parquet or flattened input first.

| Input | Projection |
|---|---|
| `class_uid = 6003`, `status_id = 1`, no API response error | Keep successful API activity only. Verify resulting service state separately. |
| `time` | UTC epoch milliseconds become ISO `event_time`. Use this value for Splunk and XSIAM `_time` or Sentinel `TimeGenerated`. |
| `cloud.account.uid`, `actor.user.uid` | `tenant_id`, `actor_id`. Verify the recipient account and effective actor granularity, especially for assumed roles. |
| `api.service.name`, `api.operation` | `feed`, `operation`. Use the exact service domain and case-sensitive API name. |
| `cloud.region` | `region_id` except AWS-002, which uses the request's affected region. |
| `api.request.data` | Request object or serialized JSON object. [Parameter map](../profiles/aws-ocsf.json) selects `target_id` and, for AWS-004 and AWS-007, `policy_id`. |

The [local converter](../tools/aws_ocsf.py) reads one event per line. Try the synthetic input from the repository root.

```sh
python3 tools/aws_ocsf.py < tests/aws-ocsf.jsonl
```

Expect two rows for AWS-003. To replay these rows in a current search, set event times within the last hour in the same order. For a self-contained Splunk example, choose AWS-003 → Splunk demo instead. The converter writes only the selected fields and a count summary on stderr. Treat account, actor and resource IDs as internal data.

Map that output to a local index and sourcetype (`aws_security`, `aws:ocsf:api`), dataset (`aws_ocsf_api`) or custom table (`AwsOcsfApi_CL`). These are example names. Keep identifier fields as strings. Preserve the original event time. Verify extraction with representative data before enabling a schedule.

- Request data is optional. Check [Security Lake](https://docs.aws.amazon.com/security-lake/latest/userguide/securitylake-cloudtrail.html) and [Backup](https://docs.aws.amazon.com/aws-backup/latest/devguide/logging-using-cloudtrail.html) event examples. Missing, redacted or differently nested parameters require a local mapping. Check skipped input counts. Never substitute a shared ID for a missing value.
- AWS-002 expands each explicit region and source pair from `autoEnableNewAccount[].sources[]` and `sources[].regions[]`. Wildcards, omitted regions and implicit defaults need inventory expansion upstream. This rule correlates source names across versions. It cannot determine exactly which member accounts lost coverage.
- Grouping by actor can miss actions split across sessions or combine different users behind one shared principal. Ordered pairs require distinct timestamps in one rolling window. Overlapping schedules can alert repeatedly. Review ingestion delay and deduplicate before enabling.
- All thresholds are starting points. Confirm delivery health on an independent audit stream when visibility into the primary logging system may be affected.
