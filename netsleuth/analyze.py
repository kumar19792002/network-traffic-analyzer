"""Turn decoded packets into findings a SOC analyst cares about."""
from __future__ import annotations

import base64
import math
import re
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .pcap import Packet

SERVICES = {20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
            67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP", 137: "NetBIOS",
            139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
            514: "Syslog", 636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
            3306: "MySQL", 3389: "RDP", 5353: "mDNS", 5355: "LLMNR", 5900: "VNC",
            8000: "HTTP-alt", 8080: "HTTP-alt", 8089: "Splunk mgmt", 9997: "Splunk forwarder"}
CLEARTEXT = {21: "FTP", 23: "Telnet", 80: "HTTP", 110: "POP3", 143: "IMAP", 161: "SNMP",
             389: "LDAP", 5900: "VNC"}


@dataclass
class Finding:
    title: str
    severity: str
    detail: str
    mitre: str = ""
    evidence: list[str] = field(default_factory=list)


@dataclass
class Results:
    packets: int
    bytes: int
    duration: float
    protocols: Counter
    services: Counter
    top_talkers: list[tuple[str, int]]
    conversations: list[tuple[str, int, int]]
    dns_queries: Counter
    findings: list[Finding]


def service_name(p: Packet) -> str:
    for port in (p.dport, p.sport):
        if port in SERVICES:
            return SERVICES[port]
    return f"{p.proto}/{min(p.sport, p.dport)}" if p.proto in ("TCP", "UDP") else p.proto


def parse_dns_query(payload: bytes) -> tuple[str, int] | None:
    """Return (name, qtype) for a DNS query packet, or None."""
    if len(payload) < 12:
        return None
    flags, qdcount = struct.unpack("!HH", payload[2:6])
    if flags & 0x8000 or qdcount < 1:  # response, or no question
        return None
    pos, labels = 12, []
    while pos < len(payload):
        n = payload[pos]
        if n == 0 or n & 0xC0:
            break
        labels.append(payload[pos + 1: pos + 1 + n].decode("ascii", "replace"))
        pos += n + 1
    if pos + 5 > len(payload) or not labels:
        return None
    qtype = struct.unpack("!H", payload[pos + 1: pos + 3])[0]
    return ".".join(labels).lower(), qtype


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def _suspicious_domain(name: str) -> str | None:
    labels = name.split(".")
    first = max(labels[:-2] or labels[:1], key=len)
    if len(name) > 60:
        return "very long name (possible DNS tunneling)"
    if len(first) >= 12 and entropy(first) > 3.5 and not re.search(r"[aeiou]{2}", first):
        return "random-looking name (possible malware-generated domain)"
    if len(labels) > 6:
        return "many sub-domain levels"
    return None


def analyze(packets: list[Packet], scan_ports: int = 15, sweep_hosts: int = 10) -> Results:
    findings: list[Finding] = []
    protocols, services = Counter(), Counter()
    talker_bytes: Counter = Counter()
    convo: dict[tuple[str, str], list[int]] = defaultdict(lambda: [0, 0])
    dns: Counter = Counter()
    dns_types: Counter = Counter()
    syn_targets: dict[str, dict[str, set[int]]] = defaultdict(lambda: defaultdict(set))
    sweep: dict[tuple[str, int], set[str]] = defaultdict(set)
    arp_claims: dict[str, set[str]] = defaultdict(set)
    cleartext_seen: dict[tuple[str, str, str], int] = defaultdict(int)
    creds: list[str] = []

    for p in packets:
        protocols[p.proto] += 1
        if p.proto in ("TCP", "UDP"):
            services[service_name(p)] += 1
        if p.src:
            talker_bytes[p.src] += p.length
        if p.src and p.dst and p.proto != "ARP":
            key = tuple(sorted((p.src, p.dst)))
            convo[key][0] += 1
            convo[key][1] += p.length

        if p.proto == "ARP" and p.arp_op == 2:
            arp_claims[p.arp_sender_ip].add(p.arp_sender_mac)

        if p.proto == "UDP" and 53 in (p.dport, p.sport):
            q = parse_dns_query(p.payload)
            if q:
                dns[q[0]] += 1
                dns_types[q[1]] += 1

        if p.syn_only:
            syn_targets[p.src][p.dst].add(p.dport)
            sweep[(p.src, p.dport)].add(p.dst)

        if p.proto == "TCP" and p.payload:
            port = p.dport if p.dport in CLEARTEXT else (p.sport if p.sport in CLEARTEXT else 0)
            if port:
                cleartext_seen[(CLEARTEXT[port], p.src if p.dport == port else p.dst,
                                p.dst if p.dport == port else p.src)] += 1
            text = p.payload[:400].decode("latin-1")
            m = re.match(r"(USER|PASS) (\S+)", text)
            if m and p.dport in (21, 110):
                shown = m.group(2) if m.group(1) == "USER" else "*" * 8
                creds.append(f"{SERVICES[p.dport]} {m.group(1)} {shown}  ({p.src} -> {p.dst})")
            m = re.search(r"Authorization: Basic ([A-Za-z0-9+/=]+)", text)
            if m:
                try:
                    user = base64.b64decode(m.group(1)).decode("latin-1").split(":", 1)[0]
                except ValueError:
                    user = "?"
                creds.append(f"HTTP Basic auth user '{user}' password ********  ({p.src} -> {p.dst})")

    # Port scans: one source sending SYNs to many ports on one host.
    for src, targets in syn_targets.items():
        for dst, ports in targets.items():
            if len(ports) >= scan_ports:
                findings.append(Finding(
                    "Port scan", "High",
                    f"{src} sent connection attempts (SYN) to {len(ports)} different ports on {dst}.",
                    "T1046 Network Service Discovery",
                    [f"ports {min(ports)}-{max(ports)}, e.g. {sorted(ports)[:10]}"]))
    # Host sweeps: one source probing the same port on many hosts.
    for (src, port), hosts in sweep.items():
        if len(hosts) >= sweep_hosts:
            findings.append(Finding(
                "Host sweep", "Medium",
                f"{src} probed port {port} ({SERVICES.get(port, 'unknown')}) on {len(hosts)} hosts.",
                "T1018 Remote System Discovery", sorted(hosts)[:10]))
    # ARP spoofing: one IP answered by more than one MAC.
    for ip, macs in arp_claims.items():
        if len(macs) > 1:
            findings.append(Finding(
                "Possible ARP spoofing", "High",
                f"{ip} was claimed by {len(macs)} different MAC addresses.",
                "T1557.002 ARP Cache Poisoning", sorted(macs)))
    if creds:
        findings.append(Finding(
            "Credentials sent in clear text", "High",
            f"{len(creds)} login attempt(s) seen without encryption. Passwords are masked here.",
            "T1040 Network Sniffing (attackers could capture these)", creds[:10]))
    for (proto, client, server), n in cleartext_seen.items():
        findings.append(Finding(
            f"Unencrypted {proto}", "Low" if proto == "HTTP" else "Medium",
            f"{client} talked to {server} over {proto} ({n} data packets). Anyone on the "
            f"network path can read it.", ""))
    odd = [(d, why) for d in dns if (why := _suspicious_domain(d))]
    if odd:
        findings.append(Finding(
            "Suspicious DNS lookups", "Medium",
            f"{len(odd)} domain(s) look random or unusually long.",
            "T1071.004 Application Layer Protocol: DNS / T1568.002 DGA",
            [f"{d}  ({why})" for d, why in odd[:10]]))
    txt = dns_types.get(16, 0)
    if txt >= 20:
        findings.append(Finding("Many DNS TXT lookups", "Medium",
                                f"{txt} TXT queries, which can be used to tunnel data.",
                                "T1071.004"))

    order = {"High": 0, "Medium": 1, "Low": 2}
    findings.sort(key=lambda f: order.get(f.severity, 9))
    times = [p.ts for p in packets if p.ts]
    return Results(
        packets=len(packets), bytes=sum(p.length for p in packets),
        duration=(max(times) - min(times)) if times else 0.0,
        protocols=protocols, services=services,
        top_talkers=talker_bytes.most_common(10),
        conversations=sorted(((f"{a} <-> {b}", v[0], v[1]) for (a, b), v in convo.items()),
                             key=lambda x: -x[2])[:10],
        dns_queries=dns, findings=findings)
