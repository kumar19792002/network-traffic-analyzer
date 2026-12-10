# Network Traffic Report

*Generated 2026-12-10 12:45 from `samples/lab_capture.pcap`*

## Summary

- **275** packets, **76.0 KB**, 16.1 seconds
- Findings: **7**

| Protocol | Packets |
|---|---|
| TCP | 249 |
| UDP | 22 |
| ARP | 4 |

### Services seen

| Service | Packets |
|---|---|
| HTTPS | 60 |
| Splunk forwarder | 40 |
| DNS | 23 |
| SSH | 21 |
| SMB | 21 |
| FTP | 3 |
| DHCP | 2 |
| HTTP | 2 |
| TCP/1 | 1 |
| TCP/2 | 1 |
| TCP/3 | 1 |
| TCP/4 | 1 |

### Top talkers

| IP | Bytes sent |
|---|---|
| 192.168.56.102 | 37.3 KB |
| 192.168.56.30 | 32.0 KB |
| 192.168.56.101 | 6.6 KB |
| 192.168.56.1 | 168 B |

### Top conversations

| Hosts | Packets | Bytes |
|---|---|---|
| 192.168.56.10 <-> 192.168.56.102 | 40 | 37.3 KB |
| 192.168.56.1 <-> 192.168.56.30 | 82 | 28.3 KB |
| 192.168.56.101 <-> 192.168.56.102 | 106 | 5.6 KB |
| 192.168.56.10 <-> 192.168.56.30 | 20 | 3.4 KB |
| 192.168.56.102 <-> 192.168.56.30 | 3 | 287 B |
| 192.168.56.101 <-> 192.168.56.20 | 1 | 54 B |
| 192.168.56.101 <-> 192.168.56.21 | 1 | 54 B |
| 192.168.56.101 <-> 192.168.56.22 | 1 | 54 B |
| 192.168.56.101 <-> 192.168.56.23 | 1 | 54 B |
| 192.168.56.101 <-> 192.168.56.24 | 1 | 54 B |

### DNS lookups

| Domain | Count |
|---|---|
| update.microsoft.com | 3 |
| www.google.com | 3 |
| splunk.com | 3 |
| github.com | 3 |
| ocsp.digicert.com | 3 |
| time.windows.com | 3 |
| xkq7vz2pltr9wq.com | 1 |
| qzr8mvx3tt6kpw.net | 1 |
| v9xqzt2rkpw7mn.info | 1 |
| aaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc.exfil-test.example | 1 |

## Findings

### 1. Port scan (High)

192.168.56.101 sent connection attempts (SYN) to 106 different ports on 192.168.56.102.

**MITRE ATT&CK:** T1046 Network Service Discovery

```
ports 1-5985, e.g. [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
```

### 2. Possible ARP spoofing (High)

192.168.56.1 was claimed by 2 different MAC addresses.

**MITRE ATT&CK:** T1557.002 ARP Cache Poisoning

```
08:00:27:bb:01:01
0a:00:27:00:00:01
```

### 3. Credentials sent in clear text (High)

3 login attempt(s) seen without encryption. Passwords are masked here.

**MITRE ATT&CK:** T1040 Network Sniffing (attackers could capture these)

```
FTP USER labadmin  (192.168.56.30 -> 192.168.56.102)
FTP PASS ********  (192.168.56.30 -> 192.168.56.102)
HTTP Basic auth user 'helpdesk' password ********  (192.168.56.30 -> 192.168.56.102)
```

### 4. Host sweep (Medium)

192.168.56.101 probed port 445 (SMB) on 21 hosts.

**MITRE ATT&CK:** T1018 Remote System Discovery

```
192.168.56.102
192.168.56.20
192.168.56.21
192.168.56.22
192.168.56.23
192.168.56.24
192.168.56.25
192.168.56.26
192.168.56.27
192.168.56.28
```

### 5. Unencrypted FTP (Medium)

192.168.56.30 talked to 192.168.56.102 over FTP (2 data packets). Anyone on the network path can read it.

### 6. Suspicious DNS lookups (Medium)

4 domain(s) look random or unusually long.

**MITRE ATT&CK:** T1071.004 Application Layer Protocol: DNS / T1568.002 DGA

```
xkq7vz2pltr9wq.com  (random-looking name (possible malware-generated domain))
qzr8mvx3tt6kpw.net  (random-looking name (possible malware-generated domain))
v9xqzt2rkpw7mn.info  (random-looking name (possible malware-generated domain))
aaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc.exfil-test.example  (very long name (possible DNS tunneling))
```

### 7. Unencrypted HTTP (Low)

192.168.56.30 talked to 192.168.56.102 over HTTP (1 data packets). Anyone on the network path can read it.

