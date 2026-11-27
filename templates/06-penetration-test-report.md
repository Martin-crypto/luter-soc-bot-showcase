---
template: pentest
title: Penetration Test Report
default_tlp: TLP:AMBER+STRICT
required: [executive summary, scope, methodology, findings summary, findings, remediation roadmap, risk rating, appendix]
based_on: PTES Reporting (Executive Summary + Technical Report) · OWASP WSTG §5 Reporting Structure · FIRST CVSS v4.0 · OWASP Risk Rating
---

# Penetration Test Report: {{client}} · {{target / application}}

| | |
|---|---|
| **Engagement ID** | {{PT-YYYY-NNN}} |
| **Classification** | TLP:AMBER+STRICT · encrypt in transit |
| **Test type** | {{external / internal / web app / API / mobile / cloud / wireless}} · {{black / grey / white box}} |
| **Test window** | {{start}} → {{end}} (UTC) |
| **Authorisation** | {{signed ROE / SoW reference, date, signatory}} |
| **Testers** | {{names, certifications}} |

## Document Control
| Version | Date | Author | Change |
|---|---|---|---|

## 1. Executive Summary
### 1.1 Background and objectives
<!-- Why the test was commissioned, what business risk it addresses, what was in scope (PTES "Background"). -->
### 1.2 Overall posture
<!-- Narrative: could we reach the goals? Systemic issues (e.g. "patch management gaps"), not individual bugs. -->
### 1.3 Risk profile
| Critical | High | Medium | Low | Informational |
|---|---|---|---|---|
| {{n}} | {{n}} | {{n}} | {{n}} | {{n}} |

**Overall risk: {{Critical/High/Medium/Low}}**, because {{the 1–2 findings that drive it}}.
### 1.4 Strategic recommendations
<!-- 3-5 business-level actions (no commands), mapped to the roadmap. -->

## 2. Scope, Limitations and Rules of Engagement
| In scope | Out of scope |
|---|---|
| {{hosts / URLs / IP ranges / accounts}} | {{…}} |

**Limitations:** {{time, credentials, broken functionality, production restrictions}}.
**Disclaimer:** point-in-time assessment; absence of findings is not proof of security.

## 3. Methodology
<!-- PTES phases (pre-engagement → intelligence gathering → threat modeling → vulnerability analysis → exploitation →
post-exploitation → reporting) and/or OWASP WSTG test categories; tools used. -->

## 4. Findings Summary
| ID | Title | Severity | CVSS v4.0 | Affected | Status |
|---|---|---|---|---|---|
| F-01 | {{SQL injection in /api/orders}} | High | 8.7 | {{…}} | Open |

## 5. Detailed Findings
<!-- Repeat this block per finding, ordered by severity. Enough detail to reproduce AND fix. Mask sensitive data. -->
### F-01 {{Title}}
| | |
|---|---|
| **Severity** | {{High}}, CVSS v4.0 **{{8.7}}** `{{CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N}}` |
| **Likelihood / impact** | {{ease of exploitation, public exploit?, access needed}} / {{data or system impact}} |
| **Affected** | {{host / URL / parameter}} |
| **References** | {{CWE-89, CVE, OWASP WSTG-INPV-05}} |

**Description:** {{what it is and why it matters}}
**Evidence / reproduction:**
```text
{{request/response or command, secrets masked}}
```
**Impact:** {{what an attacker achieves, in business terms}}
**Remediation:** {{specific fix}} · **Verification:** {{how to confirm the fix (retest step)}}

## 6. Attack Narrative (if chained)
<!-- Step-by-step path from initial foothold to objective, with ATT&CK IDs. -->

## 7. Remediation Roadmap
| Horizon | Actions | Findings addressed |
|---|---|---|
| Immediate (≤ 7 days) | | |
| Short term (≤ 30 days) | | |
| Long term (≤ 90 days) | | |

## Appendix A: Risk Rating Methodology
CVSS v4.0 qualitative scale (FIRST): None 0.0 · Low 0.1–3.9 · Medium 4.0–6.9 · High 7.0–8.9 · Critical 9.0–10.0.
Score **and** vector string are always given. Business-context adjustments affect priority only.
## Appendix B: Tools and Versions
## Appendix C: Test Checklist / Coverage (e.g. OWASP WSTG IDs tested)
## Appendix D: Evidence Register
| ID | Item | Source | SHA-256 | Acquired (UTC) |
|---|---|---|---|---|
