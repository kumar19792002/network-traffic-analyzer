"""Minimal reader for .pcap and .pcapng files (what Wireshark and tcpdump save).

Decodes Ethernet (with 802.1Q VLAN tags), Linux cooked capture, ARP, IPv4, IPv6,
TCP, UDP and ICMP. Standard library only.
"""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

LINKTYPE_NULL, LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_LINUX_SLL = 0, 1, 101, 113


@dataclass
class Packet:
    ts: float
    length: int
    proto: str = "OTHER"           # TCP / UDP / ICMP / ARP / OTHER
    src: str = ""
    dst: str = ""
    sport: int = 0
    dport: int = 0
    tcp_flags: int = 0
    payload: bytes = b""
    # ARP only
    arp_op: int = 0
    arp_sender_mac: str = ""
    arp_sender_ip: str = ""
    vlan: int | None = None

    @property
    def syn_only(self) -> bool:
        return self.proto == "TCP" and self.tcp_flags & 0x02 and not self.tcp_flags & 0x10


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def _decode_ip(data: bytes, pkt: Packet, version: int) -> None:
    if version == 4 and len(data) >= 20:
        ihl = (data[0] & 0x0F) * 4
        proto = data[9]
        pkt.src = str(ipaddress.IPv4Address(data[12:16]))
        pkt.dst = str(ipaddress.IPv4Address(data[16:20]))
        total = struct.unpack("!H", data[2:4])[0]
        body = data[ihl:total if total else None]
    elif version == 6 and len(data) >= 40:
        proto = data[6]
        pkt.src = str(ipaddress.IPv6Address(data[8:24]))
        pkt.dst = str(ipaddress.IPv6Address(data[24:40]))
        body = data[40:]
    else:
        return
    if proto == 6 and len(body) >= 20:
        pkt.proto = "TCP"
        pkt.sport, pkt.dport = struct.unpack("!HH", body[:4])
        offset = (body[12] >> 4) * 4
        pkt.tcp_flags = body[13]
        pkt.payload = body[offset:]
    elif proto == 17 and len(body) >= 8:
        pkt.proto = "UDP"
        pkt.sport, pkt.dport = struct.unpack("!HH", body[:4])
        pkt.payload = body[8:]
    elif proto in (1, 58):
        pkt.proto = "ICMP"


def _decode_ethertype(etype: int, data: bytes, pkt: Packet) -> None:
    if etype == 0x8100 and len(data) >= 4:  # 802.1Q VLAN tag
        pkt.vlan = struct.unpack("!H", data[:2])[0] & 0x0FFF
        etype = struct.unpack("!H", data[2:4])[0]
        data = data[4:]
    if etype == 0x0800:
        _decode_ip(data, pkt, 4)
    elif etype == 0x86DD:
        _decode_ip(data, pkt, 6)
    elif etype == 0x0806 and len(data) >= 28:
        pkt.proto = "ARP"
        pkt.arp_op = struct.unpack("!H", data[6:8])[0]
        pkt.arp_sender_mac = _mac(data[8:14])
        pkt.arp_sender_ip = str(ipaddress.IPv4Address(data[14:18]))
        pkt.src = pkt.arp_sender_ip
        pkt.dst = str(ipaddress.IPv4Address(data[24:28]))


def decode(linktype: int, ts: float, frame: bytes, orig_len: int) -> Packet:
    pkt = Packet(ts=ts, length=orig_len)
    try:
        if linktype == LINKTYPE_ETHERNET and len(frame) >= 14:
            _decode_ethertype(struct.unpack("!H", frame[12:14])[0], frame[14:], pkt)
        elif linktype == LINKTYPE_LINUX_SLL and len(frame) >= 16:
            _decode_ethertype(struct.unpack("!H", frame[14:16])[0], frame[16:], pkt)
        elif linktype == LINKTYPE_RAW and frame:
            _decode_ip(frame, pkt, frame[0] >> 4)
        elif linktype == LINKTYPE_NULL and len(frame) >= 4:
            _decode_ip(frame[4:], pkt, frame[4] >> 4 if len(frame) > 4 else 0)
    except (struct.error, ValueError, IndexError):
        pass  # truncated or unusual packet: keep what we have
    return pkt


def _read_pcap(buf: bytes) -> Iterator[Packet]:
    magic = buf[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    else:
        endian = ">"
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(endian + "I", buf[20:24])[0] & 0xFFFF
    pos = 24
    while pos + 16 <= len(buf):
        sec, frac, incl, orig = struct.unpack(endian + "IIII", buf[pos:pos + 16])
        pos += 16
        frame = buf[pos:pos + incl]
        pos += incl
        yield decode(linktype, sec + frac / (1e9 if nano else 1e6), frame, orig)


def _read_pcapng(buf: bytes) -> Iterator[Packet]:
    pos, endian = 0, "<"
    interfaces: list[tuple[int, float]] = []  # (linktype, seconds per tick)
    while pos + 12 <= len(buf):
        btype = struct.unpack(endian + "I", buf[pos:pos + 4])[0]
        if btype == 0x0A0D0D0A:  # Section Header Block: sets byte order
            endian = "<" if buf[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        blen = struct.unpack(endian + "I", buf[pos + 4:pos + 8])[0]
        if blen < 12:
            break
        body = buf[pos + 8:pos + blen - 4]
        if btype == 1:  # Interface Description Block
            linktype = struct.unpack(endian + "H", body[:2])[0]
            tick = 1e-6
            opts = body[8:]
            while len(opts) >= 4:
                code, olen = struct.unpack(endian + "HH", opts[:4])
                if code == 0:
                    break
                if code == 9 and olen >= 1:  # if_tsresol
                    v = opts[4]
                    tick = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                opts = opts[4 + ((olen + 3) // 4) * 4:]
            interfaces.append((linktype, tick))
        elif btype == 6 and interfaces:  # Enhanced Packet Block
            iface, hi, lo, cap, orig = struct.unpack(endian + "IIIII", body[:20])
            linktype, tick = interfaces[iface] if iface < len(interfaces) else interfaces[0]
            ts = ((hi << 32) | lo) * tick
            yield decode(linktype, ts, body[20:20 + cap], orig)
        elif btype == 3 and interfaces:  # Simple Packet Block
            orig = struct.unpack(endian + "I", body[:4])[0]
            yield decode(interfaces[0][0], 0.0, body[4:4 + orig], orig)
        pos += blen


def read_packets(path: str | Path) -> list[Packet]:
    buf = Path(path).read_bytes()
    if buf[:4] == b"\x0a\x0d\x0d\x0a":
        return list(_read_pcapng(buf))
    if buf[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        return list(_read_pcap(buf))
    raise ValueError(f"{path} is not a pcap or pcapng file")
