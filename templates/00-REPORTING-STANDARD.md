---
template: standard
purpose: House reporting standard. Every SOC Bot report follows these rules; read this first.
---

# Reporting Standard (applies to every report)

Built from: NIST SP 800-61r3 (Apr 2025, CSF 2.0 profile) · SANS PICERL · FIRST TLP 2.0 · FIRST CVSS v4.0 ·
ODNI ICD 203 (analytic standards) · PTES & OWASP WSTG reporting · MITRE ATT&CK · VERIS · The DFIR Report.

## 1. Pick the template

| Situation | Template | Typical length |
|---|---|---|
| One alert / ticket: true or false positive? | `02-alert-triage-note.md` | 1 page |
| Confirmed security incident (any size) | `01-incident-response-report.md` | 4–15 pages |
| Suspicious email reported by a user | `04-phishing-analysis-report.md` | 2–4 pages |
| A file/sample to characterise | `05-malware-analysis-report.md` | 3–10 pages |
| Proactive hunt (hypothesis, baseline, model-assisted) | `03-threat-hunt-report.md` | 2–6 pages |
| Authorised vulnerability assessment / pentest | `06-penetration-test-report.md` | 10–40 pages |
| Objective-based red team / adversary emulation | `07-red-team-report.md` | 10–30 pages |
| Intel for others: advisory, actor/campaign brief | `08-threat-intel-advisory.md` | 2–8 pages |
| Leadership update for any of the above | `09-executive-brief.md` | 1 page |

Multiple audiences? Write the full technical report **and** an executive brief; don't water one down.

## 2. Handling marking: TLP 2.0 (FIRST)
- Every report carries a TLP label in the header **and** footer of every page (`render_report.py` does this).
- Labels are exactly: `TLP:RED`, `TLP:AMBER+STRICT`, `TLP:AMBER`, `TLP:GREEN`, `TLP:CLEAR`. Use capitals and no spaces.
  - **RED**: named recipients only. **AMBER+STRICT**: the recipient's organisation only.
  - **AMBER**: the organisation and its clients, need-to-know. **GREEN**: the community, not public. **CLEAR**: public.
- Default for client/company incidents: **TLP:AMBER+STRICT**. Never mark anything CLEAR that names a victim.

## 3. Writing rules
1. **BLUF**: the first paragraph states the verdict, the impact and what the reader must do. A busy reader stops there.
2. **Every claim cites evidence**: `[E3]` refers to the Evidence Register (file, frame/row/event ID, SHA-256). No source, no claim.
3. **Times**: UTC, ISO 8601 (`2026-11-24T10:14:09Z`). If the source shows local time, give both.
4. **Defang** indicators in prose and tables: `hxxps://evil[.]example[.]com`, `185.220.101[.]43`. Raw values go only into
   machine-readable appendices.
5. **Facts vs assessments**: label assessments ("We assess…") and give probability and confidence (section 4).
6. **Root cause, not symptom**: "No MFA on VPN" is a root cause; "password was guessed" is a symptom (PTES).
7. **Recommendations**: each one has an owner, a priority (Immediate ≤24 h / Short ≤30 d / Long ≤90 d) and a verifiable outcome.
8. **Mask secrets** (passwords, tokens, personal data) in screenshots and quotes. Show only the first 3 characters.
9. **Never invent facts.** Times, IPs, domains, hashes, users and hosts come only from the evidence. `report_lint.py`
   rejects any IP, domain, hash or time that isn't in the case files. Response actions, owners and business impact
   come only from what the analyst said; otherwise write "Not provided: …". Unknown SHA-256 means "not computed", never a guess.
10. **No filler**: if a section doesn't apply, write "Not applicable: <reason>". Never delete a required section.
11. **Version control**: every revision gets a row in Document Control.

## 4. Probability and confidence (ICD 203)
Use these words, and only these, for likelihood:

| almost no chance | very unlikely | unlikely | roughly even chance | likely | very likely | almost certain |
|---|---|---|---|---|---|---|
| 1–5% | 5–20% | 20–45% | 45–55% | 55–80% | 80–95% | 95–99% |

Confidence (in the evidence and reasoning behind a judgement) is **High / Moderate / Low**. State it separately,
for example: "We assess with **moderate confidence** that the actor is **likely** financially motivated."

## 5. Severity scales
**Incident severity** (house scale; state it in the report):

| Sev | Meaning | Examples |
|---|---|---|
| SEV-1 Critical | Business-critical impact, or confirmed exfiltration of regulated/sensitive data | ransomware on servers, data breach |
| SEV-2 High | Confirmed compromise, contained to a few assets, no confirmed data loss | C2 on a workstation, credential theft |
| SEV-3 Medium | Attempted or partial compromise, controls held | blocked exploitation, successful phish with no follow-on |
| SEV-4 Low | Policy violation or low-risk event | unapproved software, failed brute force |

**Vulnerability severity**: CVSS v4.0, always with the vector string (FIRST requires both score and vector):
None 0.0 · Low 0.1–3.9 · Medium 4.0–6.9 · High 7.0–8.9 · Critical 9.0–10.0. Contextual risk (business impact ×
likelihood) may adjust the *priority*, never the CVSS score itself.

**Triage verdicts**: True Positive (malicious) · Benign True Positive (real activity, authorised) · False Positive.

## 6. Standard blocks reused by every template

**Document Control**

| Version | Date (UTC) | Author | Change |
|---|---|---|---|
| 0.1 | {{date}} | SOC Bot (local) / {{analyst}} | Initial draft |

**Evidence Register** (chain of custody)

| ID | Item | Source / location | SHA-256 | Acquired (UTC) | Notes |
|---|---|---|---|---|---|
| E1 | {{file}} | {{where it came from}} | {{hash}} | {{time}} | {{tool output used}} |

**IOC table** (defanged)

| Type | Indicator | Role / context | First seen (UTC) | Confidence |
|---|---|---|---|---|

**ATT&CK table**: only IDs that pass `report_check.py`

| Tactic | Technique ID | Technique | Evidence |
|---|---|---|---|
