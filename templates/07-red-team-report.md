---
template: redteam
title: Red Team / Adversary Emulation Report
default_tlp: TLP:RED
required: [executive summary, objectives, threat profile, attack narrative, detection and response, findings, att&ck, recommendations]
based_on: PTES (pre-engagement, post-exploitation, reporting) · MITRE ATT&CK (adversary emulation) · purple-team detection scoring
---

# Red Team Engagement Report: {{operation name}}

| | |
|---|---|
| **Engagement ID** | {{RT-YYYY-NNN}} |
| **Classification** | TLP:RED (named recipients only) |
| **Window** | {{start → end, UTC}} · **White cell / trusted agent** {{names}} |
| **Authorisation** | {{signed ROE, legal approval, emergency stop contact}} |
| **Emulated threat** | {{actor or generic profile}} |

## 1. Executive Summary
<!-- Were the crown-jewel objectives reached? How far did we get before (or without) detection? The 3 changes that
would have stopped us. -->

## 2. Objectives and Outcome
| # | Objective (agreed in ROE) | Achieved? | Time to achieve | Detected? |
|---|---|---|---|---|
| O1 | {{access finance share}} | {{Yes/Partial/No}} | {{…}} | {{Yes at step 4 / No}} |

## 3. Threat Profile Emulated
<!-- Who we pretended to be and why (intel basis), starting assumptions (assumed breach? phishing allowed?). -->

## 4. Attack Narrative
<!-- Chronological kill chain. Per step: what we did, why it worked, ATT&CK ID, defender visibility. -->
| Step | Time (UTC) | Action | ATT&CK | Outcome | Blue visibility |
|---|---|---|---|---|---|
| 1 | | {{initial access via …}} | {{T1566.002}} | {{success}} | {{none / logged / alerted / blocked}} |

## 5. Detection and Response Assessment
| Step | Logged? | Alerted? | Triaged? | Contained? | Time to detect |
|---|---|---|---|---|---|

**Key gaps:** {{telemetry missing, alert not tuned, escalation delays}}.

## 6. Findings
<!-- Control weaknesses that enabled the path. Same block as the pentest template: severity, evidence, fix. -->
| ID | Weakness | Severity | Enabled step(s) | Fix |
|---|---|---|---|---|

## 7. MITRE ATT&CK Coverage
| Tactic | Technique ID | Technique | Detected? |
|---|---|---|---|

## 8. Recommendations
| # | Recommendation | Priority | Owner | Measured by |
|---|---|---|---|---|

## 9. Clean-up and Artefacts Left
<!-- Accounts, implants, files, persistence created during the test and confirmation they were removed. Mandatory. -->
| Artefact | Location | Removed (UTC) | Verified by |
|---|---|---|---|

## Appendix: Evidence Register
| ID | Item | Source | SHA-256 | Acquired (UTC) |
|---|---|---|---|---|
