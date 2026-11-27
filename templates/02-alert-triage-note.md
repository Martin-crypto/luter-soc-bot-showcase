---
template: triage
title: Alert Triage Note
default_tlp: TLP:AMBER+STRICT
required: [verdict, alert, evidence, assessment, next steps]
based_on: SOC L1/L2 practice · SANS PICERL (Identification) · house verdict scale
---

# Alert Triage Note: {{alert name}}

| | |
|---|---|
| **Ticket / alert ID** | {{…}} |
| **Classification** | TLP:AMBER+STRICT |
| **Verdict** | **{{True Positive / Benign True Positive / False Positive}}**, confidence {{High/Moderate/Low}} |
| **Severity** | {{SEV-1..4}} · **Escalate?** {{Yes → IR / No}} |
| **Analyst** | {{name}} with SOC Bot · {{YYYY-MM-DDThh:mmZ}} |

## Alert
| Field | Value |
|---|---|
| Rule / source | {{SIEM rule, EDR, Wazuh rule id + level}} |
| Fired (UTC) | {{…}} |
| Entity | {{host · user · IP · process}} |
| Raw summary | {{one line from the alert}} |

## Evidence Reviewed
<!-- What you checked and what it showed. Cite exact values. -->
| # | Check | Result | Source |
|---|---|---|---|
| 1 | {{process tree / parent}} | {{…}} | [E1] |
| 2 | {{network connections / DNS}} | {{…}} | |
| 3 | {{user context: normal for this account?}} | {{…}} | |

## Assessment
<!-- 2-5 sentences: why this verdict. If FP: which tuning would prevent it. If TP: scope known so far. -->

## Next Steps
- [ ] {{contain / escalate to IR with ticket / close / tune rule X}}
- [ ] {{owner, deadline}}

## Indicators (if any)
| Type | Indicator (defanged) | Context |
|---|---|---|
