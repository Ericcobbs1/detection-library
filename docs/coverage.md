# Technique coverage

The [catalog](../catalog.html) counts related detections per technique. Each count is an investigative lead. A large cell can reflect several ways to observe the same event. No percentage of adversary activity or control effectiveness is implied.

Mappings use the [MITRE ATLAS data collection](https://github.com/mitre-atlas/atlas-data/blob/main/dist/ATLAS-latest.yaml) and [Enterprise ATT&CK](https://attack.mitre.org/techniques/enterprise/). These are project assessments. Verify local evidence separately. An empty list means we have no sufficiently specific technique assignment.

| Related technique | Rules | Rationale and limitation |
|---|---|---|
| [Direct prompt injection](https://atlas.mitre.org/techniques/AML.T0051.000) | 001 | A classifier flagged user input. Verify intent independently. |
| [Indirect prompt injection](https://atlas.mitre.org/techniques/AML.T0051.001) | 002, 011 | The relevant input came from a retrieved resource. Neither rule establishes model compliance. |
| [AI agent tool invocation](https://atlas.mitre.org/techniques/AML.T0053) | 004, 010, 026–028 | Actual tool execution is observed. Authorization and diversity are separate reasons for review. |
| [Additional cloud credentials](https://attack.mitre.org/techniques/T1098/001/) | 005, 044 | Key issuance can create additional access. Verify administrative intent. |
| [Additional cloud roles](https://attack.mitre.org/techniques/T1098/003/) | 015 | A privilege transition is confirmed. Check authorization. |
| [Data from information repositories](https://atlas.mitre.org/techniques/AML.T0036) | 019 | Copilot read a higher volume of labelled files than usual. Scope and purpose remain unknown. |
| [Agent monitoring tampering](https://atlas.mitre.org/techniques/AML.T0154) | 030 | An agent's audit setting was disabled. Check for scheduled maintenance. |
| [Exfiltration via agent tools](https://atlas.mitre.org/techniques/AML.T0086) | 032 | A tool delivered restricted data externally. Review the destination agreement. |
| [RAG databases](https://atlas.mitre.org/techniques/AML.T0085.000) | 034 | A retriever returned data across a prohibited tenant boundary. Verify policy state. |
| [Data from AI services](https://atlas.mitre.org/techniques/AML.T0085) | 035 | Conversation exports were downloaded. The destination is unknown. |
| [Resource-intensive queries](https://atlas.mitre.org/techniques/AML.T0034.001) | 036 | High measured token usage is a cost signal. Validate the job. |
| [Excessive queries](https://atlas.mitre.org/techniques/AML.T0034.000) | 037 | Quota rejection volume is an indirect indicator. It cannot prove charges. |
| [Agentic resource consumption](https://atlas.mitre.org/techniques/AML.T0034.002) | 038 | Repeated exhaustion of tool-step limits may indicate a loop. |
| [Cloud account creation](https://attack.mitre.org/techniques/T1136/003/) | 041 | New service principals create a potential persistence path. |
| [Brute force](https://attack.mitre.org/techniques/T1110/) | 042 | Failure concentration is weak evidence alone. Confirm the failure reason and check identity-provider health. |
| [Model artifact manipulation](https://atlas.mitre.org/techniques/AML.T0018) | 046 | Loaded bytes differ from the approved release. Investigate legitimate transformations. |
| [AI supply chain rug pull](https://atlas.mitre.org/techniques/AML.T0109) | 048 | A changed tool definition was activated after approval. Confirm the change was malicious before attributing it. |

## AWS rules

- AWS-002 and AWS-007 relate to [Disable or Modify Cloud Log](https://attack.mitre.org/techniques/T1685/002/) through changes to Security Lake source coverage or VPC query logging associations.
- AWS-003 relates to [Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/). A vault lock removal and subsequent lifecycle update warrant checking whether recovery options were reduced.
- AWS-008 relates to [Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) because multiple scanning plans were removed. Verify replacement protection.
- AWS-001, AWS-004, AWS-005 and AWS-006 retain explicit unmapped reasons. Settings or assurance changes alone provide insufficient evidence to assign a specific technique.
