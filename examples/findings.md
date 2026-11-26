# Verdict: Malicious (Confidence: 95%)

## Key findings

- F1: Risky formula found in spreadsheet (WEBSERVICE) in alerts.xlsx.
- F2: Hidden sheet 'notes' found in alerts.xlsx.
- F3: Public IP 185.220.101.43 found in alerts.xlsx.
- F4: High frequency of traffic on non-standard port 4444 in intrusion.pcap.
- F5: Beaconing behavior detected from 10.0.0.9 to 185.220.101.43:4444 (approx. 30s interval) in intrusion.pcap.
- F6: High-entropy DNS query for a8f3kq9zx7v2m1p0w4l6r5t8y3u.badcdn.top in intrusion.pcap.
- F7: TXT queries for cmd.c2tunnel.xyz in intrusion.pcap.
- F8: curl/8.4.0 User-Agent detected in HTTP traffic in intrusion.pcap.
- F9: Ingress tool transfer: 10.0.0.9 fetched dl.evil-example.ru/payload/stage2.exe from 203.0.113.50 in intrusion.pcap.
- F10: Suricata detection of DNS query to a *.top domain in intrusion.pcap.
- F11: HackTool - Generic Process Access (mimikatz.exe -> lsass.exe) on PC04.example.corp in lsass-access.evtx.
- F12: SSH brute force attempt (15 failures) from 198.51.100.77 targeting web01 in wazuh.json.
- F13: Interface entered promiscuous mode on web01 in wazuh.json.

## IOCs

- IP: 185.220.101.43 (C2/Communication)
- IP: 203.0.113.50 (Payload Host)
- IP: 198.51.100.77 (Brute Force Source)
- Domain: a8f3kq9zx7v2m1p0w4l6r5t8y3u.badcdn.top (DGA/Tunneling)
- Domain: cmd.c2tunnel.xyz (DNS C2)
- Domain: dl.evil-example.ru (Payload Download)
- Hash (SHA256): 3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f
- File: C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe

## ATT&CK techniques

- T1071.004 (Application Layer Protocol: DNS)
- T1568.002 (Dynamic Resolution: DGA)
- T1571 (Non-Standard Port)
- T1105 (Ingress Tool Transfer)
- T1003.001 (OS Credential Dumping: LSASS)
- T1110.001 (Brute Force: Password Guessing)
- T1040 (Network Sniffing)

## Recommended next actions

- Isolate host 10.0.0.9 and PC04.example.corp from the network.
- Perform full forensic imaging of 10.0.0.9 and PC04.example.corp.
- Conduct a password reset for user 'j.doe' and 'a.smith'.
- Review web01 logs for signs of successful exploitation following the promiscuous mode alert.
- Block 185.220.101.43, 203.0.113.50, and 198.51.100.77 at the perimeter.