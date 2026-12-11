"""Executive summaries. TemplateSummarizer is deterministic and offline. ClaudeSummarizer is optional."""
from __future__ import annotations

import os
from collections import Counter

import requests

from .models import SEVERITIES, Group


def digest(groups: list[Group], limit: int = 15) -> list[dict]:
    """Minimal view of the findings. Raw evidence, URLs and parameters are never included."""
    return [
        {"title": g.title, "severity": g.severity, "findings": g.count, "hosts": len(g.hosts),
         "internet_facing": g.exposed, "risk": g.risk}
        for g in groups[:limit]
    ]


class TemplateSummarizer:
    def summarize(self, groups: list[Group]) -> str:
        if not groups:
            return "No findings were reported."
        counts = Counter(g.severity for g in groups)
        mix = ", ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s])
        total = sum(g.count for g in groups)
        hosts = len({h for g in groups for h in g.hosts})
        top = groups[0]
        where = "an internet-facing host" if top.exposed else f"{len(top.hosts)} host(s)"
        return (
            f"{total} findings in {len(groups)} distinct issues across {hosts} hosts ({mix}). "
            f"Fix first: {top.title} ({top.severity}, risk {top.risk}/100) on {where}. "
            f"{top.remediation}"
        )


class ClaudeSummarizer:
    """Asks Claude for a short prioritised summary. Sends only the digest, never raw evidence."""

    URL = "https://api.anthropic.com/v1/messages"

    def __init__(self, model: str | None = None, api_key: str | None = None):
        self.api_key = api_key or os.getenv("ANTHROPIC_API_KEY")
        self.model = model or os.getenv("TRIAGE_MODEL", "claude-sonnet-5-5")
        if not self.api_key:
            raise RuntimeError("ANTHROPIC_API_KEY is not set")

    def summarize(self, groups: list[Group]) -> str:
        prompt = (
            "You are helping a security team. Below is a JSON digest of scan findings, already ranked "
            "by risk. Write a summary of at most 4 sentences for an engineering manager: what is most "
            "urgent and why, and what to fix first. Use only the data given.\n\n"
            f"{digest(groups)}"
        )
        response = requests.post(
            self.URL,
            headers={"x-api-key": self.api_key, "anthropic-version": "2023-06-01",
                     "content-type": "application/json"},
            json={"model": self.model, "max_tokens": 300,
                  "messages": [{"role": "user", "content": prompt}]},
            timeout=60,
        )
        response.raise_for_status()
        return "".join(b.get("text", "") for b in response.json()["content"] if b.get("type") == "text").strip()
