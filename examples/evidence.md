# Evidence list — demo-synthetic

Ran: sheet_triage alerts.xlsx, pcap_triage intrusion.pcap, deep_scan intrusion.pcap, evtx_triage lsass-access.evtx, wazuh_triage wazuh.json

Cover every item in findings.md, IN YOUR OWN WORDS (what happened, which host, when, which file proves it),
or dismiss it with a reason. Do not paste these lines; report_check rejects pasted lists.
Take each time from the file that item came from; never borrow a time from another file.

- F1 (alerts.xlsx): Risky formulas: WEBSERVICE( x1   [key: Risky formulas / WEBSERVICE]
- F2 (alerts.xlsx): Hidden sheets: notes (hidden)   [key: hidden]
- F3 (alerts.xlsx): public IPs in cells: 185.220.101.43   [key: 185.220.101.43]
- F4 (intrusion.pcap): Port 4444/tcp seen 12x — metasploit default [T1571 non-standard port?]   [key: 4444]
- F5 (intrusion.pcap): Beacon-like: 10.0.0.9 -> 185.220.101.43:4444 every ~30.0s (cv 0.01, 12 conns) [C2: T1071 / T1571 if odd port]   [key: 10.0.0.9 / 185.220.101.43]
- F6 (intrusion.pcap): 1 high-entropy/long DNS names e.g. a8f3kq9zx7v2m1p0w4l6r5t8y3u.badcdn.top [DGA T1568.002 or DNS tunnel T1071.004]   [key: a8f3kq9zx7v2m1p0w4l6r5t8y3u.badcdn.top]
- F7 (intrusion.pcap): TXT queries for 1 names: cmd.c2tunnel.xyz [DNS C2/tunnel? T1071.004]   [key: cmd.c2tunnel.xyz]
- F8 (intrusion.pcap): Tool-like User-Agent 'curl/8.4.0' x1 [scripted download? T1105]   [key: curl]
- F9 (intrusion.pcap): Executable/script fetched over HTTP: dl.evil-example.ru/payload/stage2.exe by 10.0.0.9 from 203.0.113.50 [T1105 ingress tool transfer]   [key: 10.0.0.9 / 203.0.113.50 / dl.evil-example.ru]
- F10 (intrusion.pcap (Suricata)): ET DNS Query to a *.top domain - Likely Hostile x1   [key: suricata / ET DNS Query to a *.top d]
- F11 (lsass-access.evtx): high x1 HackTool - Generic Process Access (mimikatz.exe, lsass.exe)   [key: HackTool - Generic Proces / hacktool / mimikatz.exe]
- F12 (wazuh.json): brute force: 198.51.100.77 → web01: 15 failures   [key: 198.51.100.77 / brute / password guessing]
- F13 (wazuh.json): rule 5104 level 8 x1: Interface entered in promiscuous(sniffing) mode   [key: 5104 / promiscuous]
