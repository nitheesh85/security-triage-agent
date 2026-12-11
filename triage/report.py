from __future__ import annotations

from .models import Group


def render_report(summary: str, groups: list[Group], external_hosts: set[str]) -> str:
    lines = ["# Security triage report", "", "## Summary", summary, ""]
    if external_hosts:
        lines += [f"Internet-facing hosts supplied: {', '.join(sorted(external_hosts))}", ""]
    lines += ["## Ranked issues", "",
              "| # | Risk | Severity | Issue | Findings | Hosts |", "|---|---|---|---|---|---|"]
    for i, g in enumerate(groups, 1):
        lines.append(f"| {i} | {g.risk} | {g.severity} | {g.title} | {g.count} | {len(g.hosts)} |")
    lines += ["", "## Details"]
    for g in groups:
        lines += [
            "", f"### {g.title}",
            f"Severity: {g.severity} | Risk: {g.risk}/100 | Source: {g.source}" + (f" | {g.cwe}" if g.cwe else ""),
            "", "Why it ranks here: " + "; ".join(g.why), "",
            "Affected: " + ", ".join(g.assets[:8]) + (f" and {len(g.assets) - 8} more" if len(g.assets) > 8 else ""),
            "", f"Suggested fix: {g.remediation}",
        ]
    return "\n".join(lines) + "\n"
