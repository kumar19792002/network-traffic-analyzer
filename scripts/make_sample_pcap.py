"""Write samples/lab_capture.pcap: normal lab traffic plus a few attacks, all on the
VirtualBox host-only network 192.168.56.0/24.

  Kali 192.168.56.101 | Windows Server 192.168.56.102 | Ubuntu/Splunk 192.168.56.10
  Gateway 192.168.56.1 | Windows client 192.168.56.30
"""
import base64
import random
import struct
from pathlib import Path

random.seed(3)
OUT = Path(__file__).resolve().parents[1] / "samples" / "lab_capture.pcap"
MAC = {"192.168.56.1": "0a:00:27:00:00:01", "192.168.56.10": "08:00:27:aa:00:10",
       "192.168.56.30": "08:00:27:aa:00:30", "192.168.56.101": "08:00:27:bb:01:01",
       "192.168.56.102": "08:00:27:aa:01:02"}
t = 1765360800.0  # 2025-12-10 10:00 UTC
frames = []


def mac(s): return bytes(int(x, 16) for x in s.split(":"))
def ip4(s): return bytes(int(x) for x in s.split("."))


def eth(src_ip, dst_ip, etype, body, src_mac=None):
    return mac(MAC.get(dst_ip, "ff:ff:ff:ff:ff:ff")) + mac(src_mac or MAC.get(src_ip, "08:00:27:00:00:99")) \
        + struct.pack("!H", etype) + body


def ipv4(src, dst, proto, body):
    total = 20 + len(body)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, random.randint(0, 65535), 0, 64, proto, 0,
                      ip4(src), ip4(dst))
    return hdr + body


def tcp(src, dst, sport, dport, flags, payload=b""):
    seg = struct.pack("!HHIIBBHHH", sport, dport, random.randint(0, 2**32 - 1), 0, 5 << 4, flags,
                      64240, 0, 0) + payload
    return eth(src, dst, 0x0800, ipv4(src, dst, 6, seg))


def udp(src, dst, sport, dport, payload):
    seg = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    return eth(src, dst, 0x0800, ipv4(src, dst, 17, seg))


def dns_query(name, qtype=1):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


def arp_reply(sender_ip, sender_mac, target_ip):
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + mac(sender_mac) + ip4(sender_ip) \
        + mac(MAC[target_ip]) + ip4(target_ip)
    return eth(sender_ip, target_ip, 0x0806, body, src_mac=sender_mac)


def add(frame, gap=0.01):
    global t
    t += gap
    frames.append((t, frame))


# Normal traffic: DNS, HTTPS, Splunk forwarding, SSH admin session
for name in ["update.microsoft.com", "www.google.com", "splunk.com", "github.com",
             "ocsp.digicert.com", "time.windows.com"] * 3:
    add(udp("192.168.56.30", "192.168.56.1", random.randint(50000, 60000), 53, dns_query(name)), 0.3)
for _ in range(60):
    add(tcp("192.168.56.30", "192.168.56.1", random.randint(50000, 60000), 443, 0x18, bytes(400)), 0.05)
for _ in range(40):
    add(tcp("192.168.56.102", "192.168.56.10", 49710, 9997, 0x18, bytes(900)), 0.05)
for _ in range(20):
    add(tcp("192.168.56.30", "192.168.56.10", 51022, 22, 0x18, bytes(120)), 0.1)

# 1. Nmap SYN scan from Kali against the Windows Server
for port in list(range(1, 101)) + [135, 139, 389, 445, 3389, 5985]:
    add(tcp("192.168.56.101", "192.168.56.102", 41234, port, 0x02), 0.002)

# 2. Ping-style sweep: Kali probes port 445 across the subnet
for host in range(20, 40):
    add(tcp("192.168.56.101", f"192.168.56.{host}", 41300, 445, 0x02), 0.003)

# 3. Clear-text FTP login and HTTP Basic auth
add(tcp("192.168.56.30", "192.168.56.102", 52001, 21, 0x18, b"USER labadmin\r\n"), 0.5)
add(tcp("192.168.56.30", "192.168.56.102", 52001, 21, 0x18, b"PASS Summer2026!\r\n"), 0.2)
basic = base64.b64encode(b"helpdesk:Welcome1").decode()
add(tcp("192.168.56.30", "192.168.56.102", 52010, 80, 0x18,
        f"GET /admin HTTP/1.1\r\nHost: 192.168.56.102\r\nAuthorization: Basic {basic}\r\n\r\n".encode()), 0.4)

# 4. Random-looking DNS names (like malware-generated domains)
for name in ["xkq7vz2pltr9wq.com", "qzr8mvx3tt6kpw.net", "v9xqzt2rkpw7mn.info",
             "a" * 20 + "." + "b" * 25 + "." + "c" * 20 + ".exfil-test.example"]:
    add(udp("192.168.56.30", "192.168.56.1", 53000, 53, dns_query(name)), 0.2)

# 5. ARP spoofing: Kali claims to be the gateway
add(arp_reply("192.168.56.1", MAC["192.168.56.1"], "192.168.56.30"), 0.3)
for _ in range(3):
    add(arp_reply("192.168.56.1", MAC["192.168.56.101"], "192.168.56.30"), 0.5)

with OUT.open("wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for ts, fr in frames:
        f.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(fr), len(fr)) + fr)
print(f"wrote {OUT} ({len(frames)} packets)")
