from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class Finding:
    source: str  # "zap" or "nmap"
    title: str
    severity: str
    asset: str  # URL or host:port
    host: str  # bare host name or IP, used for exposure and counting assets
    evidence: str = ""
    cwe: str | None = None
    solution: str = ""


@dataclass
class Group:
    """All findings that share a source and title, for example one issue seen on many URLs."""

    key: str
    title: str
    source: str
    severity: str
    findings: list[Finding]
    cwe: str | None = None
    remediation: str = ""
    exposed: bool = False
    risk: float = 0.0
    why: list[str] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.findings)

    @property
    def assets(self) -> list[str]:
        return sorted({f.asset for f in self.findings})

    @property
    def hosts(self) -> list[str]:
        return sorted({f.host for f in self.findings})
