"""Usage:
  python -m triage samples/zap_report.json samples/nmap_scan.xml --external 192.0.2.10 --out out
By default nothing is executed. Add --interactive to review each action, or --approve-ids to approve some.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .actions import ApproveIds, DenyAll, Executor, Interactive, propose_actions
from .parsers import ParseError, parse_file
from .report import render_report
from .scoring import group_findings
from .summarizer import ClaudeSummarizer, TemplateSummarizer


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="triage", description="Triage ZAP and Nmap scan results")
    parser.add_argument("files", nargs="+", help="ZAP .json and/or Nmap .xml files")
    parser.add_argument("--external", default="", help="comma-separated internet-facing hosts or IPs")
    parser.add_argument("--out", default="out", help="output folder")
    parser.add_argument("--llm", action="store_true", help="summarize with Claude (needs ANTHROPIC_API_KEY)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--interactive", action="store_true", help="review each proposed action")
    mode.add_argument("--approve-ids", default="", help="comma-separated action ids you approve")
    args = parser.parse_args(argv)

    findings = []
    try:
        for name in args.files:
            findings += parse_file(name)
        summarizer = ClaudeSummarizer() if args.llm else TemplateSummarizer()
    except (ParseError, OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3

    external = {h.strip() for h in args.external.split(",") if h.strip()}
    groups = group_findings(findings, external)
    summary = summarizer.summarize(groups)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "triage_report.md").write_text(render_report(summary, groups, external), encoding="utf-8")

    actions = propose_actions(groups)
    if args.interactive:
        approver = Interactive()
    elif args.approve_ids:
        approver = ApproveIds({i.strip() for i in args.approve_ids.split(",") if i.strip()})
    else:
        approver = DenyAll()
    outcomes = Executor(out).run(actions, approver)

    print(summary)
    print(f"\n{len(findings)} findings -> {len(groups)} issues. Report: {out / 'triage_report.md'}")
    print(f"{len(actions)} actions proposed, {sum(o.approved for o in outcomes)} approved ({approver.name}).")
    if not args.interactive and not args.approve_ids:
        for action in actions:
            print(f"  {action.id}  {action.summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
