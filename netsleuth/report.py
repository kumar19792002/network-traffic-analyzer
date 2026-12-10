"""Markdown report."""
from __future__ import annotations

from datetime import datetime

from .analyze import Results


def human_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n} B"


def to_markdown(r: Results, source: str) -> str:
    lines = [
        "# Network Traffic Report",
        "",
        f"*Generated {datetime.now():%Y-%m-%d %H:%M} from `{source}`*",
        "",
        "## Summary",
        "",
        f"- **{r.packets}** packets, **{human_bytes(r.bytes)}**, {r.duration:.1f} seconds",
        f"- Findings: **{len(r.findings)}**",
        "",
        "| Protocol | Packets |", "|---|---|",
        *[f"| {k} | {v} |" for k, v in r.protocols.most_common()],
        "",
        "### Services seen", "", "| Service | Packets |", "|---|---|",
        *[f"| {k} | {v} |" for k, v in r.services.most_common(12)],
        "",
        "### Top talkers", "", "| IP | Bytes sent |", "|---|---|",
        *[f"| {ip} | {human_bytes(b)} |" for ip, b in r.top_talkers],
        "",
        "### Top conversations", "", "| Hosts | Packets | Bytes |", "|---|---|---|",
        *[f"| {c} | {n} | {human_bytes(b)} |" for c, n, b in r.conversations],
        "",
    ]
    if r.dns_queries:
        lines += ["### DNS lookups", "", "| Domain | Count |", "|---|---|",
                  *[f"| {d} | {n} |" for d, n in r.dns_queries.most_common(15)], ""]
    lines += ["## Findings", ""]
    if not r.findings:
        lines.append("Nothing suspicious found.")
    for i, f in enumerate(r.findings, 1):
        lines += [f"### {i}. {f.title} ({f.severity})", "", f.detail, ""]
        if f.mitre:
            lines += [f"**MITRE ATT&CK:** {f.mitre}", ""]
        if f.evidence:
            lines += ["```", *f.evidence, "```", ""]
    return "\n".join(lines) + "\n"
