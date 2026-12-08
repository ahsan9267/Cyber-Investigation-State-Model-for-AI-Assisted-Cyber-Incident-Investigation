# FYP Part 1 verification

SPINE Part 1 covers collection, normalization, alert association and investigation management. The checks below let a reviewer follow a real alert from its native event to its saved case decision.

## What the live run established

On 7 December 2026, the guarded Windows lab run verified three expected routing decisions and preserved two distinct cases. The table summarizes the development-lab evidence by control.

| Input | Source evidence to inspect | Saved outcome |
| --- | --- | --- |
| Ordinary PowerShell administration | Native Sysmon process event and Wazuh rule outside the lab investigation profile | Excluded from automatic case work |
| Parent PowerShell process | Wazuh alert bound to the native Sysmon record and process GUID | `NEW_CASE`, paired case revision 1 |
| Child PowerShell process | Child's `ParentProcessGuid` matches the parent's `ProcessGuid` | `EXISTING_CASE`, paired case revision 2 |
| Independent PowerShell process | Its own native process identity and no supported association to the pair | `NEW_CASE`, independent case revision 1 |

This result comes from the development-lab runtime and verifies the controlled endpoint sequence. Step 1's dated telemetry record covers the separate Suricata EVE forwarding and capture checks. [Telemetry verification record](step-01-telemetry/validation.md)

## Trace a decision during the demonstration

1. **Start with the source.** Locate the original Wazuh alert and its corresponding Sysmon event. Check the provider, channel, native record ID and process GUID.
2. **Follow ingestion.** Compare the original with the normalized record. Check the source identity, raw hash, and normalized host, time and process fields. [Normalization and provenance](step-02-ingestion-normalization/normalization.md)
3. **Explain the route.** Compare the child's parent GUID with the parent's process GUID. Read the association reason and confirm that the independent process has its own decision.
4. **Confirm persistence.** Read back the case memberships, revisions, and resulting investigation work. Expect one paired case with two alerts and one independent case with one alert.

The evidence for a supported association comes from the endpoint records. The manager persists the route so a reviewer can explain why the case changed and retrieve the same decision later.

## Offline Step 2 checks

Use Python 3.10 or later. From the repository root in Git Bash:

```bash
python -m venv .venv
source .venv/Scripts/activate
python -m pip install -r requirements.txt
PYTHONPATH=src python -B -m unittest discover -s tests -p 'test_*.py' -v
PYTHONPATH=src python -B tools/verify_normalization.py
```

The published Step 2 baseline passed 118 unit tests and four frozen normalization scenarios, covering 41 records and 23 field checks. The recorded run used synthetic fixtures. [Step 2 verification record](step-02-ingestion-normalization/verification.md)

For database setup and operational tools, review the migration and collector prerequisites first. [Database prerequisites](../sql/README.md) · [Collector operation](step-02-ingestion-normalization/storage-and-collectors.md)

## Evidence boundaries

| Area | Verification status |
| --- | --- |
| Windows process telemetry through Wazuh | Native live verification for the controlled sequence |
| Exact parent-child association and separate independent case | Native live verification |
| Case revisions and saved investigation work | Read back after the live run |
| Suricata EVE capture and forwarding | Separate dated Step 1 check |
| AI reasoning, additional evidence acquisition and final release | Later investigation stages in the wider SPINE design |

[Repository overview](../README.md) · [Project proposal](proposal/FYP_Final_Proposal.pdf)
