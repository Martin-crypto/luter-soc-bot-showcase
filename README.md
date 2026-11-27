# SOC Bot: a private, fully offline AI analyst for confidential security evidence

**A local-LLM security analyst that triages PCAPs, spreadsheets, Wazuh alerts, Windows event logs and screenshots, then writes standards-based report documents, without a single byte leaving the machine. Confidentiality is enforced by the macOS kernel and a fail-closed guard, not by asking the model nicely. A deterministic completeness check means the model can't quietly drop a finding.**

![Runs 100% local](https://img.shields.io/badge/runs-100%25%20local-6f42c1)
![LLM](https://img.shields.io/badge/LLM-Gemma%204%2026B%20(LM%20Studio)-blue)
![Tests](https://img.shields.io/badge/tests-63%20passed-2ea44f)
![Engines](https://img.shields.io/badge/engines-tshark%20%7C%20Suricata%20%7C%20Zeek%20%7C%20YARA%20%7C%20Hayabusa-orange)
![Platform](https://img.shields.io/badge/platform-macOS%20(Apple%20Silicon)-lightgrey)
![Licence](https://img.shields.io/badge/licence-all%20rights%20reserved-lightgrey)

> **About this repository.** This is a public **showcase**: design, architecture, screenshots and real outputs from a run on a **synthetic** case. The source (guard plugin, sandbox profile, watchdog, triage engine, report templates and renderer, tests) is in a **private** repository. Reviewers can get read access on request.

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
| Model loops | Identical commands are blocked after two runs (the count resets when a case file is edited, so fix-and-recheck still works); one generation is capped at 4 minutes; 60-step turn cap | Guard plugin + agent config |
| Half-finished, gutted or invented documents | Reports are filled through a tool that can only replace named sections, and whole-file edits are blocked. Before rendering, a quality gate refuses the document if any of these hold: a field is blank, a template section is missing or duplicated, or an IP, domain, hash, time or date doesn't appear in the tool output or raw evidence. It also refuses an ATT&CK ID listed under the wrong tactic, a broken table, or an empty section. The model's own `findings.md` doesn't count as evidence | Guard plugin + deterministic scripts |
| The model claiming a document exists | Footer: `📄 Report document: ✅ rendered` or `❌ NOT rendered (N blanks left)`, based on the renderer's real output | Guard plugin |
| An AI draft passing as final | Every bot-rendered page carries **AI DRAFT · PENDING ANALYST REVIEW**. Only the analyst can remove it, by re-rendering with `--final` from their own Terminal; the guard blocks `--final` from the bot | Renderer + guard |
| Stale detection rules or a broken update | Rules refresh every 30 days into a staging copy. They're swapped in only after validation (minimum counts, YARA compiles, `suricata -T` parses), and the previous set is kept. The update never touches case data | launchd, daily 21:00 |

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

## Professional reports

Ask for a document and the bot fills a standards-based template, then renders a Word file offline (pandoc + python-docx).
Every report follows one house standard ([`00-REPORTING-STANDARD`](templates/00-REPORTING-STANDARD.md)):
- BLUF summary, every claim cited to an evidence register entry with a SHA-256
- UTC ISO-8601 times and defanged indicators
- ICD 203 probability and confidence wording
- SEV-1–4 incident scale and CVSS v4.0 with vector strings
- FIRST **TLP 2.0** marking in the header and footer of every page

| Template | Use | Built on |
|---|---|---|
| Incident Response | confirmed incidents | NIST SP 800-61r3 (2025) · SANS PICERL · The DFIR Report structure · VERIS |
| Alert Triage Note | one-page TP / FP verdict | SOC L1/L2 practice |
| Threat Hunt | proactive hunts | PEAK (Prepare · Execute · Act) with ABLE scoping |
| Phishing Analysis | reported emails | SPF / DKIM / DMARC checks · ATT&CK T1566 |
| Malware Analysis | samples | Lenny Zeltser's template (CC BY 4.0) · MBC · Pyramid of Pain |
| Penetration Test | authorised assessments | PTES reporting · OWASP WSTG · CVSS v4.0 |
| Red Team | adversary emulation | PTES · ATT&CK, with a detection scorecard and clean-up log |
| Threat Intel Advisory | sharing intel | CISA advisory layout · ICD 203 · Admiralty source grading |
| Executive Brief | leadership | one page, BLUF, decisions needed |

An organisation's own templates can be dropped into `~/SOC-Cases/_templates/`; they override the built-in version.
The templates themselves are published in [`templates/`](templates).

> **Status: beta, working.** Code generates the factual sections from the triage output and locks them so the model
> can't edit them:
> - IOC table, ATT&CK table (tactics from the offline MITRE table), evidence register with real SHA-256s, and a UTC
>   timeline built from PCAP, Suricata, Hayabusa and Wazuh timestamps;
> - title-table facts, appendices, and "Not observed." for tactics with no evidence.
>
> The local model writes only the narrative. A quality gate then refuses the document if any of these hold: an IP,
> domain, hash, time or date isn't in the tool output; an ATT&CK tactic doesn't match the technique; a host named next
> to `[F#]` isn't in that finding's evidence; a table lost its template columns; a section is empty or pasted; or
> severity is off the SEV scale.
>
> Measured on the synthetic case: before this design, 1 of 11 runs finished. After it, the bot produced a gate-clean
> document directly once, and once more after one "finish it" follow-up. Each failure in between was fixed in the
> tooling, not the prompt; causes included the Mac idle-sleeping mid-run and a template name typed with `.md`. A run
> takes about 15–20 minutes on Gemma 4 26B.
>
> The gate proves structure and grounding, not judgement. The real draft below still has narrative slips: one
> technique filed under the wrong tactic, a time window misstated, and some root-cause inference. That is why every page says
> **AI DRAFT · PENDING ANALYST REVIEW** until the analyst finalises it.

**A real bot-written draft** (synthetic case): [`examples/report/`](examples/report). It includes the `.docx` and
the Markdown it was rendered from.

<p align="center"><img src="assets/report-cover.png" width="600" alt="AI-draft incident report cover"></p>

**The gate catching a real draft.** The bot declared this report done, and it had passed the earlier, weaker checks:

![report quality gate](assets/report-gate.png)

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

## Maintenance (automatic)

A launchd job runs daily at 21:00 and catches up after sleep:
- **Detection rules**: when they're 30 days old, Suricata ET Open, YARA-Forge, Hayabusa/Sigma and MITRE ATT&CK are refreshed.
  The update downloads into staging, validates and swaps in atomically. A failed or partial download keeps the working set and raises a macOS alert.
- **Code**: if the live bot changed, it is exported to the private repo. Leak scan → full test suite → push, only if
  both pass; otherwise nothing is pushed and an alert fires.

## Honest limitations

- **No live threat intel.** Reputation lookups would send indicators to the internet, so the bot marks them "unverified" and leaves enrichment to the analyst's TI platform.
- **A local model is slower and less sharp than a frontier model.** A full four-source case takes about 5–10 minutes on an M1 Pro. The completeness check guarantees coverage, not judgement; an analyst still reviews the verdict.
- **The sandbox covers what the bot runs.** The agent process itself is kept local by configuration that the per-turn preflight verifies. A host firewall (e.g. LuLu) adds a second wall for the whole app.
- **Formal documents are beta** (see above). Chat analysis and `findings.md` are reliable. A full incident report takes 15–20 minutes on the local model, sometimes needs a "finish it" follow-up, and always needs analyst review; it stays marked AI DRAFT until the analyst finalises it.
- **macOS only**: the kernel sandbox uses `sandbox-exec`.

## Stack

Hermes Agent (profile + plugin hooks) · LM Studio (Gemma 4 26B QAT, 64K context) · Ollama (Qwen 3.5 9B, local fallback) · Wireshark/tshark · Suricata 8 + ET Open · Zeek 9 · YARA 4.6 + YARA-Forge · Hayabusa 4.4 (Sigma) · MITRE ATT&CK STIX · pandas/openpyxl/oletools · pandoc + python-docx (reports) · macOS `sandbox-exec` + launchd

---

© 2026 Martin Akumba. All rights reserved. See [LICENSE](LICENSE).
