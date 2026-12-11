"""Proposed actions, the human approval gate, and the audit log.

The rule this module enforces: nothing is executed unless an approver says yes to that exact action,
and every decision, yes or no, is written to an append-only audit log. Execution only writes local
draft files. Wiring in Jira or Slack would happen inside `Executor._execute`, behind the same gate.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

from .models import Group


@dataclass(frozen=True)
class ProposedAction:
    id: str
    kind: str  # "open_ticket" or "notify_oncall"
    group_key: str
    summary: str
    body: str


def _id(kind: str, key: str) -> str:
    return f"{kind}-{hashlib.sha1(key.encode()).hexdigest()[:8]}"


def priority_for(group: Group) -> str | None:
    if group.severity == "critical" or (group.severity == "high" and group.exposed):
        return "P1"
    if group.severity == "high":
        return "P2"
    if group.severity == "medium":
        return "P3"
    return None  # low and info findings are reported but not ticketed


def render_ticket(group: Group, priority: str) -> str:
    assets = "\n".join(f"- {a}" for a in group.assets[:10])
    more = f"\n- ...and {len(group.assets) - 10} more" if len(group.assets) > 10 else ""
    cwe = f"\nReference: {group.cwe}" if group.cwe else ""
    return (
        f"# [{priority}] {group.title}\n\n"
        f"Severity: {group.severity}  |  Risk score: {group.risk}/100  |  Source: {group.source}{cwe}\n\n"
        f"## Why this ranks here\n" + "\n".join(f"- {w}" for w in group.why) + "\n\n"
        f"## Affected assets ({len(group.assets)})\n{assets}{more}\n\n"
        f"## Suggested fix\n{group.remediation}\n"
    )


def propose_actions(groups: list[Group]) -> list[ProposedAction]:
    actions: list[ProposedAction] = []
    for group in groups:
        priority = priority_for(group)
        if priority is None:
            continue
        actions.append(ProposedAction(
            _id("open_ticket", group.key), "open_ticket", group.key,
            f"Open a {priority} ticket: {group.title} ({group.count} finding(s), risk {group.risk})",
            render_ticket(group, priority)))
        if priority == "P1":
            actions.append(ProposedAction(
                _id("notify_oncall", group.key), "notify_oncall", group.key,
                f"Notify on-call about: {group.title}",
                f"DRAFT, NOT SENT\nUrgent security finding: {group.title}\n"
                f"Affected: {', '.join(group.hosts[:5])}\nFix: {group.remediation}\n"))
    return actions


class Approver(Protocol):
    name: str

    def decide(self, action: ProposedAction) -> bool: ...


class DenyAll:
    """The default. Reports are produced, nothing is executed."""

    name = "deny-all"

    def decide(self, action: ProposedAction) -> bool:
        return False


class ApproveIds:
    """Approves only the action ids a person listed explicitly."""

    name = "approve-ids"

    def __init__(self, ids: set[str]):
        self.ids = set(ids)

    def decide(self, action: ProposedAction) -> bool:
        return action.id in self.ids


class Interactive:
    """Asks a person at the terminal about each action."""

    name = "interactive"

    def __init__(self, ask=input, show=print):
        self.ask, self.show = ask, show

    def decide(self, action: ProposedAction) -> bool:
        self.show(f"\n{action.summary}\n{action.body}")
        return self.ask(f"Approve {action.id}? [y/N] ").strip().lower() in {"y", "yes"}


class AuditLog:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, action: ProposedAction, approved: bool, approver: str) -> None:
        entry = {
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "action_id": action.id,
            "kind": action.kind,
            "group": action.group_key,
            "decision": "approved" if approved else "denied",
            "approver": approver,
        }
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")


@dataclass
class Outcome:
    action: ProposedAction
    approved: bool
    path: Path | None = None


class Executor:
    def __init__(self, out_dir: str | Path):
        self.out_dir = Path(out_dir)
        self.audit = AuditLog(self.out_dir / "audit_log.jsonl")

    def _execute(self, action: ProposedAction) -> Path:
        folder = self.out_dir / ("tickets" if action.kind == "open_ticket" else "notifications")
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{action.id}.{'md' if action.kind == 'open_ticket' else 'txt'}"
        path.write_text(action.body, encoding="utf-8")
        return path

    def run(self, actions: list[ProposedAction], approver: Approver) -> list[Outcome]:
        outcomes = []
        for action in actions:
            approved = bool(approver.decide(action))
            self.audit.record(action, approved, approver.name)
            outcomes.append(Outcome(action, approved, self._execute(action) if approved else None))
        return outcomes
