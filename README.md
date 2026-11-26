# SOC Bot: a private, fully offline AI analyst for confidential security evidence

**A local-LLM security analyst that triages PCAPs, spreadsheets, Wazuh alerts, Windows event logs and screenshots without a single byte leaving the machine. Confidentiality is enforced by the macOS kernel and a fail-closed guard, not by asking the model nicely. A deterministic completeness check means the model can't quietly drop a finding.**

![Runs 100% local](https://img.shields.io/badge/runs-100%25%20local-6f42c1)
![LLM](https://img.shields.io/badge/LLM-Gemma%204%2026B%20(LM%20Studio)-blue)
![Tests](https://img.shields.io/badge/tests-41%20passed-2ea44f)
![Engines](https://img.shields.io/badge/engines-tshark%20%7C%20Suricata%20%7C%20Zeek%20%7C%20YARA%20%7C%20Hayabusa-orange)
![Platform](https://img.shields.io/badge/platform-macOS%20(Apple%20Silicon)-lightgrey)
![Licence](https://img.shields.io/badge/licence-all%20rights%20reserved-lightgrey)

> **About this repository.** This is a public **showcase**: design, architecture, screenshots and real outputs from a run on a **synthetic** case. The source (guard plugin, sandbox profile, watchdog, triage engine, 41 tests) is in a **private** repository. Reviewers can get read access on request.

---

## The problem

SOC analysts handle evidence that must never leave the organisation: packet captures, alert exports, customer spreadsheets, incident logs. Cloud AI assistants are off the table, and a local model alone isn't enough either:

- **Agents leak by default.** Web search, memory, "helpful" sub-agents, chat history synced to notes, and inference-server logs that store every prompt. Each one is an exit.
- **Small models make confident mistakes.** In testing, the local model claimed it had saved something that had been blocked, invented an ATT&CK ID (`T159`), dropped three of thirteen findings from a report, and once looped 162 times on the same lookup.

So the design rule is: **every safety and quality property must be enforced in code, outside the model.**

## What it enforces, and where

| Risk | Control | Enforced by |
|---|---|---|
| Data leaving the Mac through tools | Every shell command is wrapped in a **macOS sandbox profile**: no network except loopback, no DNS, writes only to the case folder | The kernel (`sandbox-exec`); child processes inherit it |
| Data leaving through the agent | Tool **allowlist**: web, browser, memory, skills, sub-agents, messaging and scheduling are refused | Guard plugin, `pre_tool_call` |
| A config change quietly re-enabling the cloud | **Fail-closed preflight every turn**: every model route (main, fallback, all 19 auxiliary tasks) must be loopback, plus toolset/plugin allowlist, memory off and a sha256 pin on the sandbox profile. On any drift the turn is blocked **before** inference and a macOS alert fires | Guard plugin, `pre_llm_call` |
| Other bots or channels reaching it | Refuses bot-to-bot messages, group chats, Telegram/cron/webhook turns. It answers only in the desktop app or terminal | Guard plugin |
| Chats persisting | **24-hour retention**: sessions pruned, orphaned turn receipts removed, FTS optimised, DB VACUUMed and WAL truncated (verified with `strings`: zero traces), logs trimmed, inference-server prompt logging disabled, excluded from Time Machine | launchd watchdog, every 10 min |
| Guard silently unloaded (update/restart) | Watchdog re-attaches the guard into the running gateway and audits; on failure it alerts | launchd watchdog |
| Model claims an action that was blocked | A footer it can't remove: `🛡️ Blocked this turn (did NOT happen): save a skill` | Guard plugin, `transform_llm_output` |
| Model drops or invents findings | `case_triage` turns every tool's flags into a numbered evidence list (F1…Fn). `report_check` **rejects** the report until every item is covered, every ATT&CK ID exists in the offline MITRE table, nothing is duplicated and nothing is pasted. Result shown in a footer: `📋 Report check: ✅ REPORT OK` | Deterministic scripts + guard footer |
| Model loops | Identical commands are blocked after two runs; one generation is capped at 4 minutes; 60-step turn cap | Guard plugin + agent config |

## Architecture

<p align="center"><img src="assets/architecture.png" alt="SOC Bot architecture" width="900"></p>

<details><summary>Diagram source (Mermaid)</summary>

```mermaid
flowchart TB
    subgraph S1["① Every turn: preflight"]
        direction LR
        U(["Analyst<br/>Desktop / terminal"]) --> G1{"soc-guard<br/>preflight"}
        G1 -- "config drift · other bot ·<br/>group chat · Telegram/cron" --> L["🔒 Locked<br/>no model call · macOS alert"]
        G1 -- ok --> M["Local LLM<br/>Gemma 4 26B · 127.0.0.1"]
    end
    subgraph S2["② Every tool call: allowlist + kernel sandbox"]
        direction LR
        TC{"Tool call"} -- "web · memory · skills ·<br/>sub-agents · messaging" --> B["🛡️ Blocked<br/>footer: did NOT happen"]
        TC -- terminal --> SB["macOS sandbox<br/>no network · no DNS<br/>writes: case folder only"]
        SB --> E["Offline engines<br/>tshark · Suricata · Zeek<br/>YARA · Hayabusa · Wazuh"]
    end
    subgraph S3["③ Every report: deterministic completeness check"]
        direction LR
        CT["case_triage<br/>evidence F1…Fn"] --> R["findings.md"] --> RC{"report_check"}
        RC -- "missing item · fake<br/>ATT&CK ID · duplicate" --> R
        RC -- "REPORT OK" --> OUT(["Reply +<br/>📋 verified footer"])
    end
    S1 --> S2 --> S3
    W["⏱ Watchdog every 10 min: re-attach guard · audit · 24h chat purge + DB vacuum"]
```

</details>

## Analysis engines (all offline)

| Evidence | Engine | What it surfaces |
|---|---|---|
| PCAP / PCAPNG | `pcap_triage` (tshark) | beaconing (interval regularity), DGA-like and TXT DNS, executable downloads, tool user agents, SNI-less TLS, cleartext protocols, large outbound transfers, carved files with hashes. Every flag is tagged with candidate ATT&CK IDs |
| PCAP (deep) | `deep_scan` | **Suricata** with Emerging Threats Open (~50k signatures), **Zeek** conn/dns/http/ssl/files/notice logs, **YARA** (YARA-Forge core) over carved files |
| Windows event logs | `evtx_triage` | **Hayabusa** with ~4,000 Sigma rules: severity counts, top rules, hosts, timeline CSV |
| Wazuh alerts | `wazuh_triage` | alerts by level and rule, top sources/users/agents, MITRE IDs, brute-force bursts |
| Excel / CSV / ODS | `sheet_triage` | hidden sheets, macros (olevba), external links, `WEBSERVICE`/DDE formulas, column roles, IOCs in cells |
| Screenshots | local vision (Gemma 4) | reads alert screenshots. Only local files; remote URLs are refused |
| Any text | `ioc_extract` | refangs `hxxp`/`[.]`, separates public vs internal IPs |
| ATT&CK | `attack_lookup` | offline MITRE Enterprise table (706 techniques); `--check` rejects fake IDs |

## Demo (synthetic case)

A small but realistic intrusion spread across **four evidence types**. Everything is synthetic or public: documentation IP ranges, fictional domains and users. The EVTX file is a public Mimikatz sample from [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES).

| File | What's planted in it |
|---|---|
| `intrusion.pcap` | 12 connections to `185.220.101.43:4444` every ~30 s, a DGA-looking DNS name, a DNS TXT query, `stage2.exe` fetched with `curl` |
| `alerts.xlsx` | an alert export with a **hidden sheet** and a `WEBSERVICE()` exfil formula |
| `wazuh.json` | an SSH brute-force burst (15 failures) and a NIC switched to promiscuous mode |
| `lsass-access.evtx` | Mimikatz opening `lsass.exe` (Sysmon event 10) |

The prompt was a single sentence: *"Triage every file there, correlate across them, give me your report, save it as findings.md."* On an M1 Pro, with Gemma 4 26B running locally, it took **5 min 22 s**.

**Step 1.** `case_triage` runs every engine and turns their flags into a numbered evidence list:

![evidence list](assets/evidence-list.png)

**Step 2.** The model writes `findings.md`, and `report_check` refuses it until it is complete. These are real rejections from four runs during development:

![report check](assets/report-check.png)

**Step 3.** The reply. The footers come from the guard, not the model. This run, the model also tried to save a skill, and the footer says so:

![reply with footers](assets/bot-reply-footers.png)

**Final report** ([`examples/findings.md`](examples/findings.md)), verbatim excerpt:

```markdown
# Verdict: Malicious (Confidence: 95%)
- F5: Beaconing behavior detected from 10.0.0.9 to 185.220.101.43:4444 (approx. 30s interval) in intrusion.pcap.
- F9: Ingress tool transfer: 10.0.0.9 fetched dl.evil-example.ru/payload/stage2.exe from 203.0.113.50 in intrusion.pcap.
- F11: HackTool - Generic Process Access (mimikatz.exe -> lsass.exe) on PC04.example.corp in lsass-access.evtx.
- F12: SSH brute force attempt (15 failures) from 198.51.100.77 targeting web01 in wazuh.json.
## ATT&CK techniques
- T1071.004 · T1568.002 · T1571 · T1105 · T1003.001 · T1110.001 · T1040
```

All outputs from this run are in [`examples/`](examples):
- [`findings.md`](examples/findings.md): the final report
- [`evidence.md`](examples/evidence.md): the evidence list
- [`pcap-triage-report.md`](examples/pcap-triage-report.md): tshark triage, with conversations, ports, beaconing, DNS, HTTP, TLS and credentials
- [`deep-scan-summary.txt`](examples/deep-scan-summary.txt): Suricata and Zeek
- [`evtx-triage.txt`](examples/evtx-triage.txt): Hayabusa/Sigma
- [`wazuh-triage.txt`](examples/wazuh-triage.txt), [`sheet-triage.txt`](examples/sheet-triage.txt)
- [`synthetic-case/`](examples/synthetic-case): the synthetic input files, so you can check every claim

## Proof it stays local

**`soc-audit`**, run by the watchdog every 10 minutes, ends with `ALL LOCAL ✅`:

![soc-audit output](assets/soc-audit.png)

**The guard's real decisions**, produced by calling the plugin code:

![guard decisions](assets/guard-decisions.png)

## Honest limitations

- **No live threat intel.** Reputation lookups would send indicators to the internet, so the bot marks them "unverified" and leaves enrichment to the analyst's TI platform.
- **A local model is slower and less sharp than a frontier model.** A full four-source case takes about 5–10 minutes on an M1 Pro. The completeness check guarantees coverage, not judgement; an analyst still reviews the verdict.
- **The sandbox covers what the bot runs.** The agent process itself is kept local by configuration that the per-turn preflight verifies. A host firewall (e.g. LuLu) adds a second wall for the whole app.
- **macOS only**: the kernel sandbox uses `sandbox-exec`.

## Stack

Hermes Agent (profile + plugin hooks) · LM Studio (Gemma 4 26B QAT, 64K context) · Ollama (Qwen 3.5 9B, local fallback) · Wireshark/tshark · Suricata 8 + ET Open · Zeek 9 · YARA 4.6 + YARA-Forge · Hayabusa 4.4 (Sigma) · MITRE ATT&CK STIX · pandas/openpyxl/oletools · macOS `sandbox-exec` + launchd

---

© 2026 Martin Akumba. All rights reserved. See [LICENSE](LICENSE).
