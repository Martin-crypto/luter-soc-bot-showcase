---
template: hunt
title: Threat Hunt Report
default_tlp: TLP:AMBER+STRICT
required: [summary, hypothesis, scope, data sources, method, findings, detection, lessons]
based_on: PEAK threat hunting framework (Splunk SURGe; Prepare · Execute · Act with Knowledge) with ABLE scoping (THOR Collective HEARTH template)
---

# Threat Hunt Report: {{hunt title}}

| | |
|---|---|
| **Hunt ID** | {{H-YYYY-NNN}} <!-- H = hypothesis-driven, B = baseline, M = model-assisted --> |
| **Classification** | TLP:AMBER+STRICT |
| **Hunter** | {{name}} with SOC Bot |
| **Hunt window** | {{data from … to … (UTC)}} · **Performed** {{dates}} |
| **Outcome** | **{{Hypothesis confirmed / refuted / inconclusive}}** · {{N}} findings · {{N}} new detections |

## 1. Summary
<!-- 3-5 sentences: what we looked for, where, and the result: "We found …, we did not find …, but we did find …". -->

## 2. PREPARE
### 2.1 Hypothesis
<!-- Testable statement, e.g. "If an adversary dumped LSASS on Windows servers in the last 30 days, Sysmon EID 10 will
show non-system processes opening lsass.exe with access 0x1010/0x1410." -->

### 2.2 Scope (ABLE)
| Field | Detail |
|---|---|
| **Actor** (optional) | {{group or N/A}} |
| **Behavior** | {{TTP + ATT&CK ID}} |
| **Location** | {{endpoints, segment, cloud tenant}} |
| **Evidence** | {{log source → key fields → what malicious looks like}} |

### 2.3 Threat intel and prior work
<!-- Related reports, previous incidents, existing detections and their gaps. -->

## 3. EXECUTE
### 3.1 Data sources
| Source | Time range | Volume | Quality issues |
|---|---|---|---|

### 3.2 Method and queries
<!-- Each query: purpose, query text, result count, what you refined and why. -->
```text
{{query 1}}
```
- Result: {{…}} · Refinement: {{…}}

### 3.3 Analysis
<!-- Stacking/baselining, outliers, how each lead was resolved (benign/malicious/unknown). -->

## 4. ACT
### 4.1 Findings
| # | Finding | Verdict | Ticket | Evidence |
|---|---|---|---|---|

### 4.2 Detection engineering
<!-- Turn the hunt into durable detections: rule logic (Sigma/Suricata/YARA), threshold, expected FP rate, owner. -->
| Detection | Logic summary | Expected FPs | Status |
|---|---|---|---|

### 4.3 Data and visibility gaps
<!-- Missing logs, retention too short, fields not parsed. -->

## 5. KNOWLEDGE: Lessons
- **Worked:** {{…}} · **Improve:** {{…}} · **Automate?** {{yes/no}} · **Follow-up hunts:** {{…}}

## Appendix: Evidence Register
| ID | Item | Source | SHA-256 | Acquired (UTC) |
|---|---|---|---|---|
