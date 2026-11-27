---
template: incident
title: Incident Response Report
default_tlp: TLP:AMBER+STRICT
required: [executive summary, incident overview, timeline, technical analysis, impact, indicators, att&ck, containment, recommendations, lessons learned, evidence register]
based_on: NIST SP 800-61r3 (CSF 2.0 Respond/Recover) · SANS PICERL · The DFIR Report case structure · VERIS 4A
---

# Incident Response Report: {{incident title}}

| | |
|---|---|
| **Incident ID** | {{IR-YYYY-NNN}} |
| **Classification** | {{TLP:AMBER+STRICT}} |
| **Severity** | {{SEV-1..4}}, per the house scale |
| **Status** | {{Open / Contained / Eradicated / Recovered / Closed}} |
| **Prepared by** | {{analyst}}, with SOC Bot (local analysis) |
| **Prepared for** | {{CISO / IR lead / client}} |
| **Report date (UTC)** | {{YYYY-MM-DD}} |

## Document Control
| Version | Date (UTC) | Author | Change |
|---|---|---|---|
| 0.1 | {{date}} | {{author}} | Initial draft |

## 1. Executive Summary
<!-- BLUF, 4-8 sentences for non-technical leaders: what happened, when, how it was detected, business impact,
current status, and the 3 decisions or actions you need from them. No jargon, no IOCs. -->
{{summary}}

**Key takeaways**
- {{3–5 bullets: the most important facts, e.g. "Initial access was a password spray against exposed RDP"}}

## 2. Incident Overview
| Field | Detail |
|---|---|
| Detection source | {{EDR alert / SIEM rule / user report / third party}} |
| First malicious activity (UTC) | {{time}} [E#] |
| Detected (UTC) | {{time}} · **dwell time** {{hh:mm or days}} |
| Contained (UTC) | {{time}} · **time to contain** {{…}} |
| Affected assets | {{hosts, accounts, apps, data stores}} |
| Data involved | {{type, volume, regulated? (PII/PCI/PHI)}} |
| VERIS summary | **Actor** {{external/internal/partner + motive}} · **Action** {{hacking/malware/social/misuse/error}} · **Asset** {{…}} · **Attribute** {{confidentiality/integrity/availability}} |

## 3. Timeline (UTC)
<!-- Chronological and evidence-cited. Include detection and response actions, not just attacker steps. -->
| Time (UTC) | Host / account | Event | Source [E#] |
|---|---|---|---|
| {{2026-11-24T10:00:00Z}} | {{web01}} | {{first failed SSH login from 198.51.100[.]77}} | {{[E2] wazuh.json rule 5710}} |

## 4. Technical Analysis
<!-- One subsection per ATT&CK tactic that occurred (DFIR Report style). Delete tactics that didn't occur and write
"Not observed" in the ATT&CK table instead. Each paragraph: what, where, when, how we know [E#]. -->
### 4.1 Initial Access
### 4.2 Execution
### 4.3 Persistence
### 4.4 Privilege Escalation
### 4.5 Defense Evasion
### 4.6 Credential Access
### 4.7 Discovery
### 4.8 Lateral Movement
### 4.9 Collection
### 4.10 Command and Control
### 4.11 Exfiltration
### 4.12 Impact

### Root cause
<!-- The control failure that made this possible (e.g. "RDP exposed to the internet without MFA"), not the symptom. -->
{{root cause}}

### Attribution and assessment
<!-- Optional. ICD 203 words only: "We assess with moderate confidence that this is likely …". Say what would change your mind. -->

## 5. Impact Assessment
| Dimension | Assessment | Evidence |
|---|---|---|
| Confidentiality | {{none / suspected / confirmed + what}} | [E#] |
| Integrity | {{…}} | |
| Availability | {{downtime, systems}} | |
| Business / legal | {{regulatory notification? contractual? reputational?}} | |

## 6. Indicators of Compromise
<!-- Defanged. Network, host and behavioural indicators. Machine-readable list goes in Appendix B. -->
| Type | Indicator | Role / context | First seen (UTC) | Confidence |
|---|---|---|---|---|

## 7. MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique | Evidence |
|---|---|---|---|

## 8. Response Actions Taken
<!-- ONLY actions Martin told you were actually done. Never infer them from the recommendations. If none were
reported, write exactly: "Not provided: response actions to be confirmed by the IR lead." -->
| Phase | Action | Owner | Time (UTC) | Status |
|---|---|---|---|---|
| Containment | {{isolated 10.0.0[.]9 via EDR}} | {{SOC}} | {{…}} | Done |
| Eradication | {{removed persistence, reset credentials}} | | | |
| Recovery | {{restored from backup, monitored 72 h}} | | | |

## 9. Recommendations
| # | Recommendation | Addresses | Priority | Owner | Done when |
|---|---|---|---|---|---|
| R1 | {{enforce MFA on all remote access}} | {{root cause}} | Immediate | {{IT}} | {{no remote login without MFA}} |

## 10. Detection Opportunities
<!-- What could have caught this earlier: Sigma/Suricata/YARA logic, log sources missing, alert tuning. -->

## 11. Lessons Learned
<!-- NIST 800-61r3 emphasises continuous improvement across CSF Identify/Protect/Detect. What worked, what didn't,
what changes (people/process/technology). -->
- **Went well:** {{…}}
- **To improve:** {{…}}
- **Follow-ups:** {{ticket refs}}

## 12. Evidence Register
| ID | Item | Source / location | SHA-256 | Acquired (UTC) | Notes |
|---|---|---|---|---|---|

## Appendix A: Methodology and Tools
<!-- Tools/versions (tshark, Suricata ET Open date, Zeek, Hayabusa rules date, YARA-Forge), the analysis was performed
offline on an isolated workstation, limitations, what was NOT examined. -->

## Appendix B: Full Indicator List
<!-- Raw (non-defanged) values, one per line, for SIEM/EDR import. -->
