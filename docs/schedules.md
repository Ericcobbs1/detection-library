# Proposed UTC schedules

All schedules are disabled. Intervals and lookbacks are in minutes. The cron column uses five fields. [Scheduling guidance](rule-format.md) explains review flags.

| Rule | Every | Lookback | Splunk cron | Sentinel frequency / period | XSIAM |
|---|---:|---:|---|---|---|
| [AI-001](../detections/ai/AI-001.yaml) | 10 | 15 | `1,11,21,31,41,51 * * * *` | PT10M / PT15M | Same cron |
| [AI-002](../detections/ai/AI-002.yaml) | 10 | 10 | `2,12,22,32,42,52 * * * *` | PT10M / PT10M | Same cron |
| [AI-003](../detections/ai/AI-003.yaml) | 10 | 10 | `3,13,23,33,43,53 * * * *` | PT10M / PT10M | Same cron |
| [AI-004](../detections/ai/AI-004.yaml) | 10 | 10 | `4,14,24,34,44,54 * * * *` | PT10M / PT10M | Same cron |
| [AI-005](../detections/ai/AI-005.yaml) | 10 | 15 | `5,15,25,35,45,55 * * * *` | PT10M / PT15M | Same cron |
| [AI-006](../detections/ai/AI-006.yaml) | 10 | 15 | `6,16,26,36,46,56 * * * *` | PT10M / PT15M | Same cron |
| [AI-007](../detections/ai/AI-007.yaml) | 10 | 15 | `7,17,27,37,47,57 * * * *` | PT10M / PT15M | Same cron |
| [AI-008](../detections/ai/AI-008.yaml) | 10 | 15 | `8,18,28,38,48,58 * * * *` | PT10M / PT15M | Same cron |
| [AI-009](../detections/ai/AI-009.yaml) | 10 | 15 | `9,19,29,39,49,59 * * * *` | PT10M / PT15M | Same cron |
| [AI-010](../detections/ai/AI-010.yaml) | 10 | 30 | `0,10,20,30,40,50 * * * *` | PT10M / PT30M | Same cron |
| [AI-011](../detections/ai/AI-011.yaml) | 60 | 1440 | `11 * * * *` | PT1H / P1D | Same cron |
| [AI-012](../detections/ai/AI-012.yaml) | 10 | 15 | `2,12,22,32,42,52 * * * *` | PT10M / PT15M | Same cron |
| [AI-013](../detections/ai/AI-013.yaml) | 10 | 10 | `3,13,23,33,43,53 * * * *` | PT10M / PT10M | Same cron |
| [AI-014](../detections/ai/AI-014.yaml) | 10 | 15 | `4,14,24,34,44,54 * * * *` | PT10M / PT15M | Same cron |
| [AI-015](../detections/ai/AI-015.yaml) | 10 | 15 | `5,15,25,35,45,55 * * * *` | PT10M / PT15M | Same cron |
| [AI-016](../detections/ai/AI-016.yaml) | 10 | 15 | `6,16,26,36,46,56 * * * *` | PT10M / PT15M | Same cron |
| [AI-017](../detections/ai/AI-017.yaml) | 10 | 15 | `7,17,27,37,47,57 * * * *` | PT10M / PT15M | Same cron |
| [AI-018](../detections/ai/AI-018.yaml) | 15 | 120 | `3,18,33,48 * * * *` | PT15M / PT2H | Same cron |
| [AI-019](../detections/ai/AI-019.yaml) | 60 | 20160 | `19 * * * *` | PT1H / P14D | Review required |
| [AI-020](../detections/ai/AI-020.yaml) | 15 | 60 | `5,20,35,50 * * * *` | PT15M / PT1H | Same cron |
| [AI-021](../detections/ai/AI-021.yaml) | 10 | 30 | `1,11,21,31,41,51 * * * *` | PT10M / PT30M | Same cron |
| [AI-022](../detections/ai/AI-022.yaml) | 10 | 30 | `2,12,22,32,42,52 * * * *` | PT10M / PT30M | Same cron |
| [AI-023](../detections/ai/AI-023.yaml) | 10 | 15 | `3,13,23,33,43,53 * * * *` | PT10M / PT15M | Same cron |
| [AI-024](../detections/ai/AI-024.yaml) | 60 | 1440 | `24 * * * *` | PT1H / P1D | Same cron |
| [AI-025](../detections/ai/AI-025.yaml) | 10 | 10 | `5,15,25,35,45,55 * * * *` | PT10M / PT10M | Same cron |
| [AI-026](../detections/ai/AI-026.yaml) | 10 | 10 | `6,16,26,36,46,56 * * * *` | PT10M / PT10M | Same cron |
| [AI-027](../detections/ai/AI-027.yaml) | 10 | 15 | `7,17,27,37,47,57 * * * *` | PT10M / PT15M | Same cron |
| [AI-028](../detections/ai/AI-028.yaml) | 10 | 15 | `8,18,28,38,48,58 * * * *` | PT10M / PT15M | Same cron |
| [AI-029](../detections/ai/AI-029.yaml) | 10 | 30 | `9,19,29,39,49,59 * * * *` | PT10M / PT30M | Same cron |
| [AI-030](../detections/ai/AI-030.yaml) | 10 | 15 | `0,10,20,30,40,50 * * * *` | PT10M / PT15M | Same cron |
| [AI-031](../detections/ai/AI-031.yaml) | 10 | 15 | `1,11,21,31,41,51 * * * *` | PT10M / PT15M | Same cron |
| [AI-032](../detections/ai/AI-032.yaml) | 10 | 15 | `2,12,22,32,42,52 * * * *` | PT10M / PT15M | Same cron |
| [AI-033](../detections/ai/AI-033.yaml) | 10 | 15 | `3,13,23,33,43,53 * * * *` | PT10M / PT15M | Same cron |
| [AI-034](../detections/ai/AI-034.yaml) | 10 | 15 | `4,14,24,34,44,54 * * * *` | PT10M / PT15M | Same cron |
| [AI-035](../detections/ai/AI-035.yaml) | 10 | 30 | `5,15,25,35,45,55 * * * *` | PT10M / PT30M | Same cron |
| [AI-036](../detections/ai/AI-036.yaml) | 10 | 10 | `6,16,26,36,46,56 * * * *` | PT10M / PT10M | Same cron |
| [AI-037](../detections/ai/AI-037.yaml) | 5 | 5 | `2,7,12,17,22,27,32,37,42,47,52,57 * * * *` | PT5M / PT5M | Review required |
| [AI-038](../detections/ai/AI-038.yaml) | 10 | 30 | `8,18,28,38,48,58 * * * *` | PT10M / PT30M | Same cron |
| [AI-039](../detections/ai/AI-039.yaml) | 10 | 15 | `9,19,29,39,49,59 * * * *` | PT10M / PT15M | Same cron |
| [AI-040](../detections/ai/AI-040.yaml) | 10 | 15 | `0,10,20,30,40,50 * * * *` | PT10M / PT15M | Same cron |
| [AI-041](../detections/ai/AI-041.yaml) | 10 | 30 | `1,11,21,31,41,51 * * * *` | PT10M / PT30M | Same cron |
| [AI-042](../detections/ai/AI-042.yaml) | 10 | 10 | `2,12,22,32,42,52 * * * *` | PT10M / PT10M | Same cron |
| [AI-043](../detections/ai/AI-043.yaml) | 15 | 60 | `13,28,43,58 * * * *` | PT15M / PT1H | Same cron |
| [AI-044](../detections/ai/AI-044.yaml) | 10 | 15 | `4,14,24,34,44,54 * * * *` | PT10M / PT15M | Same cron |
| [AI-045](../detections/ai/AI-045.yaml) | 10 | 15 | `5,15,25,35,45,55 * * * *` | PT10M / PT15M | Same cron |
| [AI-046](../detections/ai/AI-046.yaml) | 10 | 15 | `6,16,26,36,46,56 * * * *` | PT10M / PT15M | Same cron |
| [AI-047](../detections/ai/AI-047.yaml) | 10 | 30 | `7,17,27,37,47,57 * * * *` | PT10M / PT30M | Same cron |
| [AI-048](../detections/ai/AI-048.yaml) | 10 | 30 | `8,18,28,38,48,58 * * * *` | PT10M / PT30M | Same cron |
| [AI-049](../detections/ai/AI-049.yaml) | 10 | 15 | `9,19,29,39,49,59 * * * *` | PT10M / PT15M | Same cron |
| [AI-050](../detections/ai/AI-050.yaml) | 10 | 15 | `0,10,20,30,40,50 * * * *` | PT10M / PT15M | Same cron |
| [AWS-001](../detections/aws/AWS-001.yaml) | 15 | 30 | `1,16,31,46 * * * *` | PT15M / PT30M | Same cron |
| [AWS-002](../detections/aws/AWS-002.yaml) | 15 | 60 | `2,17,32,47 * * * *` | PT15M / PT1H | Same cron |
| [AWS-003](../detections/aws/AWS-003.yaml) | 15 | 60 | `3,18,33,48 * * * *` | PT15M / PT1H | Same cron |
| [AWS-004](../detections/aws/AWS-004.yaml) | 15 | 30 | `4,19,34,49 * * * *` | PT15M / PT30M | Same cron |
| [AWS-005](../detections/aws/AWS-005.yaml) | 15 | 30 | `5,20,35,50 * * * *` | PT15M / PT30M | Same cron |
| [AWS-006](../detections/aws/AWS-006.yaml) | 15 | 60 | `6,21,36,51 * * * *` | PT15M / PT1H | Same cron |
| [AWS-007](../detections/aws/AWS-007.yaml) | 15 | 30 | `7,22,37,52 * * * *` | PT15M / PT30M | Same cron |
| [AWS-008](../detections/aws/AWS-008.yaml) | 15 | 30 | `8,23,38,53 * * * *` | PT15M / PT30M | Same cron |
