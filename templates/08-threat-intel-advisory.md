---
template: intel
title: Threat Intelligence Advisory
default_tlp: TLP:GREEN
required: [summary, key judgments, technical details, att&ck, indicators, detection, mitigations, sources]
based_on: CISA/FBI Cybersecurity Advisory structure · ODNI ICD 203 analytic standards · FIRST TLP 2.0 · Admiralty (NATO) source grading
---

# Threat Advisory: {{title}}

| | |
|---|---|
| **Advisory ID** | {{TI-YYYY-NNN}} |
| **Classification** | {{TLP:GREEN}}: community sharing, not public |
| **Audience** | {{SOC, IR, IT ops, executives}} |
| **Published (UTC)** | {{…}} · **Valid until / review** {{…}} |

## 1. Summary
<!-- What is happening, who is at risk, what to do NOW (3 bullets). -->
**Actions to take today:**
1. {{…}}
2. {{…}}
3. {{…}}

## 2. Key Judgments
<!-- ICD 203: probability words + confidence, kept separate from facts. Say what would change the assessment. -->
- We assess with **{{high/moderate/low}} confidence** that {{…}} is **{{likely}}** {{…}}.

## 3. Technical Details
<!-- Activity description organised by ATT&CK tactic, including tools, infrastructure, victimology. -->

## 4. MITRE ATT&CK Techniques
| Tactic | Technique ID | Technique | Use |
|---|---|---|---|

## 5. Indicators of Compromise
<!-- Defanged; include first/last seen and confidence. Note IOC decay: IPs/domains age quickly. -->
| Type | Indicator | Context | First / last seen | Confidence |
|---|---|---|---|---|

## 6. Detection
<!-- Behaviour-based rules (Sigma, Suricata, YARA) and hunting queries, beyond IOCs. -->

## 7. Mitigations
| Mitigation | Addresses | Priority |
|---|---|---|

## 8. Sources and Reliability
<!-- Admiralty grading: source reliability A (reliable) to F (cannot judge); information credibility 1 (confirmed)
to 6 (cannot judge). -->
| # | Source | Reliability | Credibility | Date |
|---|---|---|---|---|

## 9. Revision History
| Version | Date | Change |
|---|---|---|
