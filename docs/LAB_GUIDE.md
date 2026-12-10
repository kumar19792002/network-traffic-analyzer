# Lab Guide: Catching Attacks in Network Traffic

**Lab:** my SOC home lab (VirtualBox) · **Time:** about 1 hour · **Skills:** packet capture, Nmap, ARP, DNS, Wireshark

## Goal

Capture real traffic on my lab network, create some "bad" traffic on purpose from Kali, and use `netsleuth` to find it, the same way a SOC analyst reviews a capture during an investigation.

## Lab setup

All machines are on the VirtualBox **host-only network 192.168.56.0/24** (no internet exposure).

| Machine | Role | IP |
|---|---|---|
| Kali Linux | Attacker | 192.168.56.101 |
| Windows Server 2025 | Target / file server | 192.168.56.102 |
| Ubuntu Server | Splunk + FTP test server | 192.168.56.10 |
| Mac mini (host) | Runs the capture and the analyzer | 192.168.56.1 (vboxnet0) |

```
            Host-only network 192.168.56.0/24
   ┌────────────┬──────────────┬──────────────┬────────────┐
   │            │              │              │            │
 Kali .101   WinServer .102  Ubuntu .10    Mac mini .1
(attacker)    (target)      (Splunk, FTP)  (capture + netsleuth)
```

> Lab rule: only scan and attack machines I own, on the isolated host-only network.

## Step 1: Start a capture on the host

On the Mac mini, find the host-only adapter and start capturing:

```bash
ifconfig | grep -A2 vboxnet          # usually vboxnet0
sudo tcpdump -i vboxnet0 -w ~/captures/lab_$(date +%F).pcap
```

(Or open Wireshark, choose `vboxnet0`, and press Start.)

📸 **Screenshot 1:** tcpdump or Wireshark capturing on vboxnet0.

## Step 2: Make some normal traffic

From the Windows Server: browse a site, run `nslookup github.com`, and open a file share.
From Ubuntu: `ping -c 4 192.168.56.102`.

This gives the analyzer "normal" traffic to compare against.

## Step 3: Port scan from Kali (T1046)

```bash
nmap -sS -p 1-1000 192.168.56.102
```

📸 **Screenshot 2:** Nmap output in Kali.

## Step 4: Host sweep from Kali (T1018)

```bash
nmap -sS -p 445 192.168.56.0/24
```

## Step 5: Clear-text login (why FTP is dangerous)

On Ubuntu, install a test FTP server:

```bash
sudo apt install -y vsftpd && sudo systemctl start vsftpd
```

From Kali, log in with a **test account** (never a real password):

```bash
ftp 192.168.56.10        # user: labtest   password: a throwaway lab password
```

## Step 6: (Optional) ARP spoofing (T1557.002)

From Kali, pretend to be the gateway for the Windows Server for 20 seconds, then stop with Ctrl+C:

```bash
sudo arpspoof -i eth0 -t 192.168.56.102 192.168.56.1
```

## Step 7: Stop the capture and analyze it

Press Ctrl+C in tcpdump, then:

```bash
cd network-traffic-analyzer
python3 -m netsleuth ~/captures/lab_YYYY-MM-DD.pcap --report reports/lab_report.md
```

📸 **Screenshot 3:** netsleuth output showing the port scan and clear-text login.
📸 **Screenshot 4:** the same port scan in Wireshark (filter: `tcp.flags.syn==1 && tcp.flags.ack==0`).

## Step 8: Check the result in Wireshark

| Finding | Wireshark filter to confirm it |
|---|---|
| Port scan | `ip.src==192.168.56.101 && tcp.flags.syn==1 && tcp.flags.ack==0` |
| Clear-text FTP | `ftp.request.command == "PASS"` |
| ARP spoofing | `arp.duplicate-address-detected` |
| DNS lookups | `dns.flags.response == 0` |

## Done when

- [ ] Capture file saved from vboxnet0
- [ ] netsleuth found the port scan from 192.168.56.101
- [ ] netsleuth found the clear-text FTP login (with the password masked)
- [ ] Each finding confirmed with a Wireshark filter
- [ ] Short incident note written (below)
- [ ] Screenshots added to `screenshots/`

## Incident note (5 lines)

```
Date/time:   [when you ran the scan]
What:        Port scan and SMB sweep from 192.168.56.101 (Kali) against 192.168.56.102
How found:   netsleuth on a vboxnet0 capture; confirmed in Wireshark
Impact:      Reconnaissance only; FTP login seen in clear text
Action:      Block scanner IP; replace FTP with SFTP; alert on SYN scans in Splunk
```

## What I learned

- [Write 2–3 points in your own words, e.g. how a SYN scan looks at the packet level]
- [Why FTP and HTTP Basic auth expose passwords]
- [What surprised you]

## Share it

- **LinkedIn:** one screenshot of the findings + 3 sentences on what you caught and how.
- **GitHub:** push `reports/lab_report.md` and your screenshots.
