# PCAP triage: intrusion.pcap

## ⚑ Findings to review first
- Port 4444/tcp seen 12x — metasploit default [T1571 non-standard port?]
- Beacon-like: 10.0.0.9 -> 185.220.101.43:4444 every ~30.0s (cv 0.01, 12 conns) [C2: T1071 / T1571 if odd port]
- 1 high-entropy/long DNS names e.g. a8f3kq9zx7v2m1p0w4l6r5t8y3u.badcdn.top [DGA T1568.002 or DNS tunnel T1071.004]
- TXT queries for 1 names: cmd.c2tunnel.xyz [DNS C2/tunnel? T1071.004]
- Tool-like User-Agent 'curl/8.4.0' x1 [scripted download? T1105]
- Executable/script fetched over HTTP: dl.evil-example.ru/payload/stage2.exe by 10.0.0.9 from 203.0.113.50 [T1105 ingress tool transfer]

_1 public IPs, 3 domains → ~/SOC-Cases/demo-synthetic/triage-intrusion/iocs.txt_

## Capture
```
File name:           ~/SOC-Cases/demo-synthetic/intrusion.pcap
Number of packets:   16
Data size:           1016 bytes
Capture duration:    329.766881 seconds
Earliest packet time: 2026-10-26 08:33:19.823832
Latest packet time:   2026-10-26 08:38:49.590713
Data byte rate:      3.08 bytes/sec
Data bit rate:       24.65 bits/sec
SHA256:              9b0904f7ff89819be4dec32d2088ed4e674548b55f41742c8232343134cbebda
SHA1:                9a74cf242f44e10a2ee5117969b1e165cd94f509
```

## Protocol hierarchy
```
frame                                    frames:16 bytes:1016
  eth                                    frames:16 bytes:1016
    ip                                   frames:16 bytes:1016
      tcp                                frames:14 bytes:842
        http                             frames:1 bytes:140
      udp                                frames:2 bytes:174
        dns                              frames:2 bytes:174
===================================================================
```

## Top conversations (by bytes, one direction)
| src | dst | bytes | pkts |
|---|---|---|---|
| 10.0.0.9 | 185.220.101.43 | 648 | 12 |
| 10.0.0.9 | 203.0.113.50 | 194 | 2 |
| 10.0.0.9 | 10.0.0.2 | 174 | 2 |

## Destination ports (new TCP connections / UDP packets)
| port | proto | count | note |
|---|---|---|---|
| 4444 | tcp | 12 | metasploit default |
| 53 | udp | 2 |  |
| 80 | tcp | 1 |  |

## Possible beaconing (regular interval, cv<0.3)
| src | dst | port | conns | mean_gap_s | cv |
|---|---|---|---|---|---|
| 10.0.0.9 | 185.220.101.43 | 4444 | 12 | 30.0 | 0.01 |

## Large outbound (internal -> public, >5 MB)
_none_

## DNS — 2 unique names, 0 NXDOMAIN, 1 TXT-queried names
| query | count |
|---|---|
| a8f3kq9zx7v2m1p0w4l6r5t8y3u.badcdn.top | 1 |
| cmd.c2tunnel.xyz | 1 |

### Odd DNS names (long / high-entropy label → DGA or tunneling?)
| name | count | entropy | len |
|---|---|---|---|
| a8f3kq9zx7v2m1p0w4l6r5t8y3u.badcdn.top | 1 | 4.61 | 38 |

## HTTP requests (1)
| src | dst | port | method | host | uri | user-agent |
|---|---|---|---|---|---|---|
| 10.0.0.9 | 203.0.113.50 | 80 | GET | dl.evil-example.ru | /payload/stage2.exe | curl/8.4.0 |

## TLS ClientHello (0; 0 without SNI)
_none_

## Cleartext credentials (tshark -z credentials; values masked)
```
Packet     Protocol         Username         Info           …
------     --------         --------         --------
```
