"""Command line entry point.

    python -m netsleuth capture.pcapng
    python -m netsleuth capture.pcap --report report.md --json findings.json
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from .analyze import analyze
from .pcap import read_packets
from .report import human_bytes, to_markdown

COLORS = {"High": "\033[31m", "Medium": "\033[33m", "Low": "\033[36m"}
RESET = "\033[0m"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="netsleuth",
                                description="Summarize a Wireshark/tcpdump capture and flag "
                                            "suspicious network activity.")
    p.add_argument("capture", help=".pcap or .pcapng file")
    p.add_argument("--scan-ports", type=int, default=15,
                   help="ports one source must probe on one host to count as a port scan")
    p.add_argument("--sweep-hosts", type=int, default=10,
                   help="hosts one source must probe on one port to count as a sweep")
    p.add_argument("--report", help="save a Markdown report")
    p.add_argument("--json", dest="json_out", help="save findings as JSON")
    args = p.parse_args(argv)

    packets = read_packets(args.capture)
    r = analyze(packets, args.scan_ports, args.sweep_hosts)
    color = sys.stdout.isatty()

    print(f"{r.packets} packets, {human_bytes(r.bytes)}, {r.duration:.1f} s of traffic\n")
    print("Protocols: " + ", ".join(f"{k} {v}" for k, v in r.protocols.most_common()))
    print("Services:  " + ", ".join(f"{k} {v}" for k, v in r.services.most_common(8)))
    print("\nTop talkers (bytes sent):")
    for ip, b in r.top_talkers[:5]:
        print(f"  {ip:<18} {human_bytes(b)}")
    if r.dns_queries:
        print("\nTop DNS lookups:")
        for name, n in r.dns_queries.most_common(5):
            print(f"  {n:>4}  {name}")
    print(f"\nFindings: {len(r.findings)}")
    for f in r.findings:
        tag = f"[{f.severity}]"
        if color:
            tag = f"{COLORS.get(f.severity, '')}{tag}{RESET}"
        print(f"{tag} {f.title}: {f.detail}" + (f"  ({f.mitre})" if f.mitre else ""))
        for e in f.evidence[:3]:
            print(f"      {e}")

    if args.report:
        Path(args.report).write_text(to_markdown(r, args.capture), encoding="utf-8")
        print(f"\nReport written to {args.report}")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps([asdict(f) for f in r.findings], indent=2),
                                       encoding="utf-8")
        print(f"Findings written to {args.json_out}")
    return 2 if any(f.severity == "High" for f in r.findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
