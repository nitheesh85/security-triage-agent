"""Grouping and risk scoring. The score is deliberately simple so a reviewer can verify it by hand."""
from __future__ import annotations

from collections import defaultdict

from .knowledge import remediation_for
from .models import SEVERITIES, Finding, Group

WEIGHT = {"critical": 10.0, "high": 8.0, "medium": 5.0, "low": 2.0, "info": 0.5}
EXPOSURE_MULTIPLIER = 1.5
MAX_SPREAD_BONUS = 0.9  # each extra occurrence adds 10%, up to +90%
_MAX_RAW = WEIGHT["critical"] * EXPOSURE_MULTIPLIER * (1 + MAX_SPREAD_BONUS)


def risk_score(severity: str, count: int, exposed: bool) -> float:
    """severity weight x exposure x spread, scaled to 0-100.

    Spread: the same issue on many assets is more urgent than on one.
    Exposure: findings on internet-facing hosts count 1.5x.
    """
    spread = 1 + min(0.1 * max(count - 1, 0), MAX_SPREAD_BONUS)
    raw = WEIGHT[severity] * (EXPOSURE_MULTIPLIER if exposed else 1.0) * spread
    return round(100 * raw / _MAX_RAW, 1)


def group_findings(findings: list[Finding], external_hosts: set[str] | None = None) -> list[Group]:
    external = {h.lower() for h in (external_hosts or set())}
    buckets: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        buckets[f"{f.source}:{f.title}"].append(f)

    groups: list[Group] = []
    for key, items in buckets.items():
        first = items[0]
        severity = min((f.severity for f in items), key=SEVERITIES.index)
        exposed = any(f.host.lower() in external for f in items)
        group = Group(key=key, title=first.title, source=first.source, severity=severity, findings=items,
                      cwe=first.cwe, remediation=remediation_for(first), exposed=exposed)
        group.risk = risk_score(severity, len(items), exposed)
        group.why = [f"{severity} severity (weight {WEIGHT[severity]:g})"]
        if exposed:
            group.why.append("on an internet-facing host (x1.5)")
        if len(items) > 1:
            group.why.append(f"seen {len(items)} times across {len(group.hosts)} host(s)")
        groups.append(group)
    return sorted(groups, key=lambda g: (-g.risk, SEVERITIES.index(g.severity), g.title))
