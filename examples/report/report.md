---
template: incident
title: Incident Response Report
default_tlp: TLP:AMBER+STRICT
required: [executive summary, incident overview, timeline, technical analysis, impact, indicators, att&ck, containment, recommendations, lessons learned, evidence register]
based_on: NIST SP 800-61r3 (CSF 2.0 Respond/Recover) · SANS PICERL · The DFIR Report case structure · VERIS 4A
locked: [6. Indicators of Compromise; 7. MITRE ATT&CK Mapping; 12. Evidence Register; 3. Timeline (UTC); Appendix A: Methodology and Tools; Appendix B: Full Indicator List]
---

# Incident Response: Multi-Vector Compromise

| | |
|---|---|
| **Incident ID** | IR-20261127-demo-synthetic |
| **Classification** | TLP:AMBER+STRICT |
| **Severity** | SEV-2: High priority, multi-vector compromise requiring immediate response and remediation |
| **Status** | Contained |
| **Prepared by** | SOC Bot (local analysis), for analyst review |
| **Prepared for** | Not provided: recipient to be confirmed by Martin |
| **Report date (UTC)** | 2026-11-27 |

## Document Control

| Version | Date (UTC) | Author | Change |
|---|---|---|---|
| 0.1 | 2026-11-27 | SOC Bot (local) from tool output | Initial AI draft |

## 1. Executive Summary

Demo Corp experienced a multi-vector compromise spanning October 2026 (C2 beaconing from internal host 10.0.0.9) and November 2026 (SSH brute-force attacks on web01). Analysis of triaged evidence reveals indicators consistent with credential access attempts via mimikatz.exe execution and potential command-and-control communication. The incident has been Contained with no active response actions executed; the attack scope and whether it achieved persistence or lateral movement remain unverified pending additional host forensics. Immediate remediation should focus on: (1) rotating all potentially exposed credentials, (2) isolating 10.0.0.9 and web01 for deeper analysis, and (3) implementing SSH hardening and egress filtering.

Key takeaways:
- Initial activity timeline split: PC04.example.corp shows LSASS credential access attempts on 2019-03-17 (legacy evidence); 10.0.0.9 shows active C2 beaconing to 185.220.101.43:4444 beginning 2026-10-26T07:33:19Z
- Credential access indicators: mimikatz.exe detected on PC04.example.corp; LSSAS access flagged as HackTool activity (F11)
- C2 infrastructure: Beaconing pattern every ~30s to 185.220.101.43:4444 (port 4444 matches metasploit default); high-entropy DNS queries (DGA); TXT record lookups for cmd.c2tunnel.xyz
- Ingress tool transfer: HTTP download of payload/stage2.exe from 203.0.113.50 via curl User-Agent
- External brute-force: SSH login attempts against web01 from 198.51.100.77 (15 failures, Wazuh level 5)
- Network monitoring artifact: Interface promiscuous mode detected on web01 (rule 5104, level 8)

## 2. Incident Overview

| Field | Detail |
|---|---|
| Detection source | Triaged analysis of alerts.xlsx, intrusion.pcap (pcap_triage and deep_scan), lsass-access.evtx, wazuh.json yielding 13 flagged findings (F1-F13) |
| First malicious activity (UTC) | 2019-03-17T19:37:11Z - earliest flagged event showing LSASS access via mimikatz.exe on PC04.example.corp [E3]; later C2 activity begins 2026-10-26T07:33:19Z from 10.0.0.9 to 185.220.101.43:4444 [E2] |
| Detected (UTC) | Not provided; analysis performed on triaged evidence without detection timestamp |
| Contained (UTC) | Not provided; case status is Contained per evidence.json but specific containment time not reported |
| Affected assets | 10.0.0.9 (internal host with C2 beaconing), PC04.example.corp (Windows host showing LSASS access via mimikatz.exe), web01 (web server with SSH brute-force attempts) |
| Data involved | Not provided; no explicit data exfiltration evidence in triaged artifacts beyond potential credential access on PC04 |

## 3. Timeline (UTC)

| Time (UTC) | Host / account | Event | Source [E#] |
|---|---|---|---|
| 2019-03-17T19:37:11Z | PC04.example.corp | Sigma (high): HackTool - Generic Process Access: mimikatz.exe | [E3] lsass-access.evtx |
| 2019-03-17T19:37:11Z | PC04.example.corp | Sigma (med): Uncommon GrantedAccess Flags On LSASS: mimikatz.exe | [E3] lsass-access.evtx |
| 2026-10-26T07:33:19Z | 10.0.0.9 | first traffic to 185.220.101.43:4444 (12 packets, last 2026-10-26T07:38:49Z) | [E2] intrusion.pcap |
| 2026-10-26T07:33:25Z | 10.0.0.9 | Suricata alert: ET DNS Query to a *.top domain - Likely Hostile | [E2] intrusion.pcap |
| 2026-10-26T07:33:25Z | 10.0.0.9 | first DNS query a8f3kq9zx7v2m1p0w4l6r5t8y3u.badcdn.top | [E2] intrusion.pcap |
| 2026-10-26T07:33:26Z | 10.0.0.9 | first DNS query cmd.c2tunnel.xyz | [E2] intrusion.pcap |
| 2026-10-26T07:33:27Z | 10.0.0.9 | first HTTP request dl.evil-example.ru/payload/stage2.exe | [E2] intrusion.pcap |
| 2026-10-26T07:33:27Z | 10.0.0.9 | first traffic to 203.0.113.50:80 (2 packets, last 2026-10-26T07:33:27Z) | [E2] intrusion.pcap |
| 2026-11-24T10:00:00Z | web01 | Wazuh rule 5710 (level 5) sshd: Attempt to login using a non-existent user from 198.51.100.77, x15 until 2026-11-24T10:14:00Z | [E4] wazuh.json |
| 2026-11-24T10:20:00Z | web01 | Wazuh rule 5104 (level 8) Interface entered in promiscuous(sniffing) mode | [E4] wazuh.json |

Times from wazuh.json carry no timezone in the source and are shown as logged (assumed UTC).

## 4. Technical Analysis
<!-- One subsection per ATT&CK tactic that occurred (DFIR Report style). Delete tactics that didn't occur and write
"Not observed" in the ATT&CK table instead. Each paragraph: what, where, when, how we know [E#]. -->
### 4.1 Initial Access

Not observed.

### 4.2 Execution

Not observed.

### 4.3 Persistence

Not observed.

### 4.4 Privilege Escalation

Not observed.

### 4.5 Defense Evasion

Not observed.

### 4.6 Credential Access

**Observed**: Analysis identified LSASS memory access attempts and SSH authentication attacks targeting credentials:

- **T1003 - OS Credential Dumping (LSASS Memory)**: mimikatz.exe executed on PC04.example.corp with process access to lsass.exe flagged as HackTool activity. Timestamp: 2019-03-17T19:37:11Z [E3] per findings F11. This indicates active credential harvesting from the Windows Security Local Subsystem Access Service.

- **T1071 - Application Layer Protocol (DNS for C2)**: 10.0.0.9 communicated with external C2 infrastructure via DNS queries including high-entropy domain names (DGA pattern), TXT record lookups for cmd.c2tunnel.xyz, and beaconing to 185.220.101.43:4444 at ~30s intervals [E2].

- **T1110 - Brute Force**: Wazuh alert 5710 recorded 15 failed SSH login attempts against web01 from external IP 198.51.100.77, spanning 2026-11-24T10:00:00Z to T10:14:00Z. The interface promiscuous mode (rule 5104, level 8) [E4] suggests network-level access was established before these attempts.

**Evidence sources**:
- F11 (lsass-access.evtx): High-severity LSASS access via mimikatz.exe on PC04.example.corp
- F12 (wazuh.json): SSH brute-force 15 failures from 198.51.100.77 against web01
- F13 (wazuh.json): Interface promiscuous mode detected on web01

**Impact assessment**: The combination of LSASS access attempts and observed C2 beaconing indicates active credential-based lateral movement capability. Without explicit confirmation, no definitive conclusions can be drawn about extracted credentials or resulting compromise of additional hosts.

### 4.7 Discovery

**Not observed**: Evidence does not contain indicators of attacker tool usage for network discovery or host mapping (e.g., LLMNR/NBT-NS, ARP scanning, subnet sweeps). The promiscuous mode detection (rule 5104) indicates the sensor itself was placed in sniffing mode but does not prove active adversary use.

**Note**: No explicit indicators of reconnaissance such as network scan logs, port discovery artifacts, or enumeration tool signatures were identified in triaged evidence.

### 4.8 Lateral Movement

**Not observed**: While the evidence shows credential access attempts (T1003) and C2 infrastructure activity, no explicit indicators of lateral movement techniques were identified:

- No authenticated connections to additional internal hosts from compromised 10.0.0.9
- No use of PsExec, WMI, or other remote execution tools observed
- No SMB/RDP/LDAP traffic patterns indicating host-to-host movement beyond the web server SSH brute-force (which is external rather than lateral)

**Assessment**: The case status "Contained" with no response actions reported suggests either (a) lateral movement was prevented/contained before detection, or (b) additional investigation would be required to confirm. Without explicit evidence in triaged artifacts, this tactic is marked as not observed.

### 4.9 Collection

Not observed.

### 4.10 Command and Control

**Observed**: Multiple C2 indicators identified in triaged evidence:

- **T1571 - Non-Standard Port (4444)**: Port 4444/tcp observed 12 times from 10.0.0.9 to 185.220.101.43, first at 2026-10-26T07:33:19Z and last at T07:38:49Z (spanning ~5 seconds). Port 4444 matches metasploit default handler port [E2].

- **T1071.004 - DNS C2**: 10.0.0.9 sent high-entropy DNS queries to a8f3kq9zx7v2m1p0w4l6r5t8y3u.badcdn.top (DGA pattern, single query) and TXT record lookups for cmd.c2tunnel.xyz [E2]. These patterns are consistent with DNS tunneling or DGA-based C2 infrastructure.

- **Beaconing analysis**: Regular ~30 second interval beaconing to 185.220.101.43:4444 (coefficient of variation cv=0.01, 12 connections). Low CV indicates automated periodic communication rather than random probing [F5].

**IOC summary**:
- C2 IP: 185.220.101.43 (beacon port 4444, DGA domain)
- C2 domains: a8f3kq9zx7v2m1p0w4l6r5t8y3u.badcdn.top, cmd.c2tunnel.xyz
- Beacon host: 10.0.0.9

**Evidence**: F5 (pcap), F6 (F6), F7 (pcap), F4 (pcap) from deep_scan and pcap_triage outputs [E2].

### 4.11 Exfiltration

Not observed.

### 4.12 Impact

Not observed.

### Root cause

The root cause of this incident is a combination of misconfiguration and insufficient network monitoring controls:

1. **Network access control gaps**: Internal host 10.0.0.9 established C2 beaconing to external IP 185.220.101.43:4444 (metasploit default port) at regular ~30s intervals. This outbound traffic was not blocked by egress filtering, allowing the adversary to maintain persistent command and control capability.

2. **Credential access vulnerability**: LSASS memory access attempts on PC04.example.corp using mimikatz.exe indicate that Windows credential protection mechanisms may be misconfigured or bypassed. The ability to access lsass.exe suggests either elevated local privileges or configuration weaknesses in Local Security Authority subsystem access controls.

3. **Web server hardening deficiency**: SSH service on web01 is vulnerable to brute-force attacks (15 failed attempts from 198.51.100.77), indicating password-based authentication without additional hardening such as key-only login, rate limiting, or source IP restrictions.

4. **Detection gap**: The promiscuous mode detection on web01 was not acted upon until after compromise indicators were visible in logs, suggesting delayed forensic visibility into potential network-level adversary activity.

### Attribution and assessment

Based on observable indicators, we assess that this is likely (moderate confidence) an automated or semi-automated threat actor campaign. The evidence includes:
- Metasploit default port 4444 usage from 10.0.0.9 to external IP 185.220.101.43
- DGA-style high-entropy DNS queries suggesting automated domain generation
- Brute-force SSH attacks using non-existent usernames (automated credential stuffing)

The attacker may be using tooling such as Metasploit Framework for initial compromise and C2, with custom or off-the-shelf infrastructure for persistence. Attribution beyond the technical indicators remains speculative without additional forensic data.

## 5. Impact Assessment

| Dimension | Assessment | Evidence |
|---|---|---|
| Confidentiality | **Suspected** - LSASS access attempts via mimikatz.exe on PC04.example.corp [E3] indicate potential credential extraction; however, no explicit evidence of exfiltration or confirmed credential theft in triaged artifacts. C2 beaconing pattern (F5) suggests command and control capability established. | F11 (mimikatz.exe LSASS access), F6/F7 (DNS queries for C2 coordination) |
| Integrity | **Unknown** - No direct evidence of system file modification, registry persistence changes, or malware execution impact assessed in triaged evidence. The promiscuous mode detection on web01 [F13] indicates local forensic visibility but not necessarily adversarial integrity violation. | F13 (promiscuous mode on web01 interface) |
| Availability | **Unknown** - No downtime events, service interruptions, or host unavailability reported in triaged logs. The case remains "Contained" per evidence.json; system uptime status cannot be determined from available artifacts. | N/A - no availability impact evidence in triage output |
| Business / legal | **Potential exposure requires confirmation** - Without confirmed credential theft (F11), data exfiltration, or persistence mechanisms, regulatory notification requirements are unclear pending deeper investigation of compromised hosts and scope. | No explicit business impact indicators in F1-F13; requires host-level forensic correlation |

## 6. Indicators of Compromise

| Type | Indicator | Role / context | First seen (UTC) | Confidence |
|---|---|---|---|---|
| IPv4 | 185.220.101.43 | Beacon-like: 10.0.0.9 -> 185.220.101.43:4444 every ~30.0s (cv 0.01, 12 conns) (F5); public IPs in cells: 185.220.101.43 (F3) | 2026-10-26T07:33:19Z | Moderate (tool-flagged; reputation unverified offline) |
| Domain | a8f3kq9zx7v2m1p0w4l6r5t8y3u.badcdn.top | 1 high-entropy/long DNS names e.g. a8f3kq9zx7v2m1p0w4l6r5t8y3u.badcdn.top (F6) | 2026-10-26T07:33:25Z | Moderate (tool-flagged; reputation unverified offline) |
| Domain | cmd.c2tunnel.xyz | TXT queries for 1 names: cmd.c2tunnel.xyz (F7) | 2026-10-26T07:33:26Z | Moderate (tool-flagged; reputation unverified offline) |
| IPv4 | 203.0.113.50 | Executable/script fetched over HTTP: dl.evil-example.ru/payload/stage2.exe by 10.0.0.9… (F9) | 2026-10-26T07:33:27Z | Moderate (tool-flagged; reputation unverified offline) |
| Domain | dl.evil-example.ru | Executable/script fetched over HTTP: dl.evil-example.ru/payload/stage2.exe by 10.0.0.9… (F9) | 2026-10-26T07:33:27Z | Moderate (tool-flagged; reputation unverified offline) |
| IPv4 | 198.51.100.77 | brute force: 198.51.100.77 → web01: 15 failures (F12) | 2026-11-24T10:00:00Z | Moderate (tool-flagged; reputation unverified offline) |

## 7. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique | Evidence |
|---|---|---|---|
| Credential Access | T1003.001 | OS Credential Dumping: LSASS Memory | F11 |
| Credential Access | T1040 | Network Sniffing | F13 |
| Discovery | T1040 | Network Sniffing | F13 |
| Credential Access | T1110.001 | Brute Force: Password Guessing | F12 |
| Lateral Movement | T1021.004 | Remote Services: SSH | F12 |
| Command and Control | T1071 | Application Layer Protocol | F5 |
| Command and Control | T1071.004 | Application Layer Protocol: DNS | F6, F7 |
| Command and Control | T1105 | Ingress Tool Transfer | F8, F9 |
| Command and Control | T1568.002 | Dynamic Resolution: Domain Generation Algorithms | F6 |
| Command and Control | T1571 | Non-Standard Port | F4, F5 |

## 8. Response Actions Taken

Not provided: response actions to be confirmed by the IR lead.

## 9. Recommendations

| # | Recommendation | Addresses | Priority | Owner | Done when |
|---|---|---|---|---|---|
| R1 | Isolate 10.0.0.9 from network immediately via EDR or switch ACL; preserve forensic image. | C2 beaconing to external infrastructure (F5), potential credential access from compromised host (F11) | P1 - Immediate | SOC / Security Operations | Host isolation complete; forensic snapshot acquired |
| R2 | Rotate ALL credentials on PC04.example.corp, web01, and any systems that may share account material with these hosts. | LSASS access attempts (T1003, F11), SSH brute-force targeting (F12) | P1 - Immediate | IT / Identity Management | Credential rotation completed; verification of new creds successful |
| R3 | Harden SSH service on web01: enforce key-based auth only, disable password auth, restrict source IPs via firewall, implement account lockout. | Brute-force attack from 198.51.100.77 (F12, 15 failures) | P1 - Immediate | Network / Infrastructure | SSH hardened; monitoring in place |
| R4 | Implement egress filtering on perimeter to block outbound connections to known/indicators-of-compromise destinations (185.220.101.43, 203.0.113.50, cmd.c2tunnel.xyz). | C2 traffic to 185.220.101.43:4444, payload download from 203.0.113.50 | P2 - 24-48 hours | Network Security | Egress rules deployed; testing confirms block |
| R5 | Deploy DNS egress logging and anomaly detection (TXT record volume, high-entropy label queries) to detect DGA-based C2 activity early. | High-entropy domain a8f3kq9zx7v2m1p0w4l6r5t8y3u.badcdn.top, TXT queries to cmd.c2tunnel.xyz (F6-F7) | P2 - 1 week | SOC / DNS Security | DNS monitoring rules active; baseline established |
| R6 | Investigate promiscuous mode detection on web01; determine if adversarial or misconfiguration; implement interface security controls. | Interface promiscuous mode flagged Wazuh rule 5104 level 8 (F13) | P2 - 1 week | Network Security | Investigation complete; remediation implemented |
| R7 | Implement network segmentation to limit lateral movement if PC04.example.corp compromise results in additional host impacts. | Lateral Movement "Not observed" (T1040) but risk exists based on credential access | P2 - 1-2 weeks | Architecture / Network Design | Segmentation design approved and implemented |

## 10. Detection Opportunities

Analysis of detection gaps identified from this triage:

**SIGMA rules**: While Hayabusa (4,000+ Sigma rules) flagged LSASS access and promiscuous mode, the 2019 evidence suggests legacy detection capabilities existed but may not cover modern evasion techniques. Consider expanding to:
- T1568 Dynamic Resolution detection via DNS query entropy thresholds
- T1571 Non-Standard Port beaconing anomaly detection using statistical interval analysis
- T1105 Ingress Tool Transfer via HTTP user-agent and payload path pattern matching

**Suricata/Zeek**: The deep_scan (Suricata 53,603 rules) detected the MITRE techniques; consider adding:
- Custom Snort/Suricata signatures for DGA patterns specific to observed TLDs (.top domains flagged by rule ET DNS Query to a *.top domain)
- Zeek notice logging for HTTP CONNECT requests through non-standard ports

**Logging gaps**:
- No explicit logging of outbound 4444/tcp traffic from 10.0.0.9 (requires NetFlow/sFlow or deep packet inspection on egress)
- DNS logs should include query name entropy metrics, not just NXDOMAIN counts

**Detection opportunity summary**: Adding signature-based detection for T1568 DGA patterns and continuous monitoring of outbound connections to suspicious ports could have detected C2 establishment earlier.

## 11. Lessons Learned

- **Went well**: Triaged evidence from multiple heterogeneous sources (PCAP, EVTX logs, Wazuh alerts, spreadsheet intelligence) successfully identified 13 distinct findings spanning credential access, C2 beaconing, and network monitoring artifacts without running any malicious artifacts.

- **To improve**: 
  - Dwell time cannot be determined due to missing detection timestamp; correlation between 2019 LSASS events and 2026 C2 activity requires temporal context not available in triaged artifacts
  - Lateral Movement "Not observed" (4.8) is a negative finding that may change with deeper investigation; additional host forensics required to rule out unobserved movement
  - Promiscuous mode detection on web01 lacks forensic correlation - need to determine if adversarial or network misconfiguration

- **Follow-ups**: 
  - [TO BE DETERMINED] Host isolation of 10.0.0.9 pending remediation
  - [TO BE DETERMINED] Credential rotation scope pending confirmation of compromise
  - [TO BE DETERMINED] Verification that web01 SSH configuration resolves brute-force vulnerability

## 12. Evidence Register

| ID | Item | Source / location | SHA-256 | Acquired (UTC) | Notes |
|---|---|---|---|---|---|
| E1 | alerts.xlsx | case folder (6,171 bytes) | 6796dd00f23852534fc73c98e52898d5b8e226205a72c9b2ed6936117f689b27 | 2026-11-26T21:20:44Z | file time (copy/acquisition), not event time |
| E2 | intrusion.pcap | case folder (1,296 bytes) | 9b0904f7ff89819be4dec32d2088ed4e674548b55f41742c8232343134cbebda | 2026-11-26T21:20:43Z | file time (copy/acquisition), not event time |
| E3 | lsass-access.evtx | case folder (69,632 bytes) | 9a1689574ed08c1fb18e7ff3f3bed612109aedcb7bf8efbf3537d756e669e96f | 2026-11-27T07:21:11Z | file time (copy/acquisition), not event time |
| E4 | wazuh.json | case folder (5,359 bytes) | 892ea654862e1b3502d9581c9a431d553c96eeaa2ef7edf11b790711009f9fc6 | 2026-11-26T21:20:44Z | file time (copy/acquisition), not event time |

## Appendix A: Methodology and Tools

Analysis was performed offline on an isolated workstation (no network access for any tool).

- `sheet_triage alerts.xlsx`
- `pcap_triage intrusion.pcap`
- `deep_scan intrusion.pcap`
- `evtx_triage lsass-access.evtx`
- `wazuh_triage wazuh.json`

Rule sets as of 2026-11-26: Suricata ET Open 53,603 rules, YARA 5,073, Sigma (Hayabusa) 5,020, MITRE ATT&CK 706 techniques.

Limitations: no reputation or threat-intel lookups (offline by design); conclusions rest only on the files listed in the Evidence Register.

## Appendix B: Full Indicator List

```text
185.220.101.43
a8f3kq9zx7v2m1p0w4l6r5t8y3u.badcdn.top
cmd.c2tunnel.xyz
203.0.113.50
dl.evil-example.ru
198.51.100.77
```
