# SPINE

**Cyber Investigation State Model for AI-Assisted Cyber Incident Investigation**

Final Year Project, Part 1 · BS Cyber Security · Riphah International University

SPINE turns security alerts into evidence-backed investigation cases. Given related alerts, it preserves the source records, explains why they were grouped, and records the case revision and investigation work that follow. The Part 1 implementation covers the path from Windows and network telemetry through the Investigation Manager.

[Architecture](docs/architecture/detailed-architecture.png) · [Part 1 verification](docs/fyp-part-1-verification.md) · [Project proposal](docs/proposal/FYP_Final_Proposal.pdf)

## Part 1 implementation

| Step | Component | What the reviewer can inspect |
| --- | --- | --- |
| 1 | Security telemetry and alerts | Wazuh, Windows Sysmon and Suricata EVE configuration, source identity, and dated collection checks |
| 2 | Ingestion and normalization | A common event representation, original records, hashes, normalized fields, and source provenance |
| 3 | Alert-to-case association | An auditable decision to open or extend a case, including the process evidence that supports the decision |
| 4 | Investigation Manager | Persisted routing decisions, case membership and revisions, and work for the resulting investigation |

[Step 1 telemetry](docs/step-01-telemetry/configuration.md) · [Step 2 ingestion](docs/step-02-ingestion-normalization/README.md) · [Step 3 association](docs/step-03-alert-association/README.md) · [Step 4 manager](docs/step-04-persistent-manager/README.md)

## How an alert becomes a case

```mermaid
flowchart TD
    alerts["In-scope alerts from Wazuh or Suricata"] --> ingest["Normalize alerts and preserve originals"]
    ingest --> link{"Step 3: Clear match to one case?"}
    link -->|Yes| attach["Recommend the existing case"]
    link -->|No| create["Recommend a new case"]
    attach --> persist["Step 4: Apply and persist the route"]
    create --> persist
```

SPINE investigates alerts generated upstream. The development-lab intake checks configured detector sources and rules before normalizing alerts for case association. Sysmon telemetry provides supporting evidence, such as the process GUIDs used to link the child to its parent. The Investigation Manager applies the association recommendation and persists the decision, case state and investigation work.

## Live demonstration

On **7 December 2026**, the Windows development lab verified **three expected routes across two cases** against the persisted case state. The run used association policy `alert_association/1.7.0`. The published Step 3 snapshot documents policy `alert_association/1.6.0`. [Step 3 published scope](docs/step-03-alert-association/README.md)

| Control | Observed outcome |
| --- | --- |
| Ordinary PowerShell administration | Sysmon recorded the process. Its Wazuh alert was outside the lab investigation profile, so it created no case work. |
| Parent PowerShell process | Opened the paired case at revision 1 |
| Child process with a matching parent GUID | Joined the paired case at revision 2 |
| Independent PowerShell process | Opened a separate case at revision 1 |

The PowerShell demo exercises the Sysmon and Wazuh path. Step 1's Suricata capture and forwarding have their own verification record. [What was checked and how to read the results](docs/fyp-part-1-verification.md)

## Review this repository

1. Follow the data flow in the architecture and use the Part 1 table to map each stage to its saved output.
2. Read the telemetry verification and normalization notes for the source and evidence contracts.
3. Use the Part 1 verification guide to review the lab results and run the offline checks.

Configuration examples are under `config/`. The telemetry operations guide documents the Windows service lifecycle and lab-specific adaptations. [Configuration](config/README.md) · [Telemetry operations](docs/step-01-telemetry/operations.md) · [Contributing](CONTRIBUTING.md)

## Project team

Muhammad Ahsan Qureshi and Mubbashir Ahmed

Supervisor **Syed Yawar Abbas**, Faculty of Computing, Riphah International University
