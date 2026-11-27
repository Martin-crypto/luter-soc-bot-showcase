---
template: phishing
title: Phishing Email Analysis Report
default_tlp: TLP:AMBER+STRICT
required: [verdict, message details, header analysis, content analysis, indicators, scope, actions]
based_on: SOC phishing-triage practice · RFC 7208 (SPF) / 6376 (DKIM) / 7489 (DMARC) · MITRE T1566
---

# Phishing Analysis: {{subject line, defanged}}

| | |
|---|---|
| **Case ID** | {{PH-YYYY-NNN}} |
| **Classification** | TLP:AMBER+STRICT |
| **Verdict** | **{{Malicious phishing / Spam / Legitimate / Simulation}}**, confidence {{H/M/L}} |
| **Type** | {{credential harvest · malware attachment · BEC/invoice fraud · callback (TOAD) · QR (quishing)}} |
| **Reported by / via** | {{user, button, mail gateway}} · {{UTC}} |

## 1. Summary
<!-- BLUF: what the email tried to do, whether anyone interacted, what has been done. -->

## 2. Message Details
| Field | Value |
|---|---|
| From (display / address) | {{"IT Helpdesk" <it@paypa1-support[.]com>}} |
| Reply-To / Return-Path | {{…}} (mismatch?) |
| To / recipients count | {{…}} |
| Subject | {{…}} |
| Date (UTC) | {{…}} |
| Message-ID | {{…}} |
| Attachments | {{name · type · size · SHA-256}} |

## 3. Header Analysis
| Check | Result | Meaning |
|---|---|---|
| SPF | {{pass/fail/softfail/none}}, {{domain}} | |
| DKIM | {{pass/fail}}, d={{…}} | |
| DMARC | {{pass/fail}}, policy {{p=…}} | |
| Received chain | {{originating IP 203.0.113[.]5, ASN, hops}} | |
| Sender domain age / lookalike | {{registered N days ago? homoglyph of …}} | |

## 4. Content Analysis
- **Lure / pretext:** {{urgency, authority, invoice, MFA reset…}}
- **Links:** displayed text vs real target
  | Displayed | Actual (defanged) | Final landing | Purpose |
  |---|---|---|---|
- **Attachment analysis:** {{file type, macros (olevba), embedded URLs, sandbox result if available}} <!-- use 05 template for deep malware work -->
- **Brand impersonated:** {{…}}

## 5. Indicators of Compromise
| Type | Indicator (defanged) | Context |
|---|---|---|

## 6. Scope and Exposure
| Question | Answer | Evidence |
|---|---|---|
| How many mailboxes received it? | {{…}} | |
| Who clicked / opened / replied? | {{…}} | |
| Credentials entered? | {{yes/no/unknown}} | |
| Follow-on activity (logins, MFA prompts, mailbox rules)? | {{…}} | |

## 7. Actions
| Action | Owner | Status |
|---|---|---|
| Purge from all mailboxes | | |
| Block sender / domain / URLs at gateway and proxy | | |
| Reset credentials + revoke sessions for affected users | | |
| User notification / awareness note | | |

## ATT&CK
| Tactic | Technique ID | Technique | Evidence |
|---|---|---|---|
| Initial Access | T1566.00{{1/2/3}} | Phishing: {{attachment/link/service}} | |

## Evidence Register
| ID | Item | Source | SHA-256 | Acquired (UTC) |
|---|---|---|---|---|
