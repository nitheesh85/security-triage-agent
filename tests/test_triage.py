import json
from pathlib import Path

import pytest

from triage import summarizer as summarizer_module
from triage.actions import (
    ApproveIds, DenyAll, Executor, Interactive, priority_for, propose_actions, render_ticket,
)
from triage.cli import main
from triage.knowledge import remediation_for
from triage.models import Finding
from triage.parsers import ParseError, is_outdated, parse_file, parse_nmap, parse_zap
from triage.scoring import group_findings, risk_score
from triage.summarizer import ClaudeSummarizer, TemplateSummarizer, digest

ZAP = "samples/zap_report.json"
NMAP = "samples/nmap_scan.xml"


@pytest.fixture(scope="module")
def findings():
    return parse_file(ZAP) + parse_file(NMAP)


def f(title="Issue", severity="medium", host="10.0.0.1", source="zap", cwe=None, solution="", evidence=""):
    return Finding(source, title, severity, f"http://{host}/", host, evidence, cwe, solution)


# ---------- parsers ----------
def test_zap_sample_parses_every_instance():
    zap = parse_file(ZAP)
    assert len(zap) == 24
    sqli = [x for x in zap if x.title == "SQL Injection"]
    assert len(sqli) == 2 and sqli[0].severity == "high" and sqli[0].cwe == "CWE-89"
    assert sqli[0].host == "staging.example.test"
    assert "<p>" not in sqli[0].solution


def test_nmap_sample_findings():
    nmap = parse_file(NMAP)
    titles = {x.title for x in nmap}
    assert len(nmap) == 14
    assert {"Telnet exposed", "SMB exposed", "RDP exposed", "Database port exposed (MySQL)"} <= titles
    assert "Outdated OpenSSH 6.6.1" in titles and "Outdated Apache httpd 2.2.15" in titles
    assert not any("8080" in x.asset for x in nmap), "closed ports must be ignored"
    assert not any("OpenSSH 8.9" in x.title for x in nmap), "a supported version is not outdated"


@pytest.mark.parametrize(
    "product, version, expected",
    [("OpenSSH", "6.6.1", True), ("OpenSSH", "8.9p1", False), ("Apache httpd", "2.2.15", True),
     ("Apache httpd", "2.4.57", False), ("nginx", "1.0", False), ("MySQL", "5.5.62", True), ("OpenSSH", "", False)],
)
def test_is_outdated(product, version, expected):
    assert is_outdated(product, version) is expected


def test_bad_inputs_raise_parse_error(tmp_path):
    with pytest.raises(ParseError):
        parse_zap({"not": "zap"})
    with pytest.raises(ParseError):
        parse_nmap("<html></html>")
    with pytest.raises(ParseError):
        parse_nmap("<nmaprun>")
    bad = tmp_path / "scan.txt"
    bad.write_text("x")
    with pytest.raises(ParseError):
        parse_file(bad)


def test_xml_with_entities_is_rejected():
    evil = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><nmaprun>&a;</nmaprun>'
    with pytest.raises(ParseError, match="entity"):
        parse_nmap(evil)


# ---------- remediation ----------
def test_remediation_prefers_curated_advice_then_scanner_text():
    assert "parameterized" in remediation_for(f(title="SQL Injection", cwe="CWE-89", solution="vendor text"))
    assert "X-Frame-Options" in remediation_for(f(title="Missing Anti-clickjacking Header"))
    assert remediation_for(f(title="Weird thing", solution="do the vendor thing")) == "do the vendor thing"
    assert "Review the finding" in remediation_for(f(title="Weird thing"))


# ---------- scoring and grouping ----------
def test_risk_score_is_monotonic_and_bounded():
    assert risk_score("critical", 1, False) > risk_score("high", 1, False) > risk_score("low", 1, False)
    assert risk_score("high", 1, True) > risk_score("high", 1, False)
    assert risk_score("high", 5, False) > risk_score("high", 1, False)
    assert risk_score("critical", 100, True) == 100.0


def test_spread_bonus_is_capped():
    assert risk_score("high", 10, False) == risk_score("high", 500, False)


def test_findings_are_grouped_by_issue(findings):
    groups = group_findings(findings)
    assert len(groups) == 22
    xss = next(g for g in groups if g.title.startswith("Cross Site Scripting"))
    assert xss.count == 3 and len(xss.assets) == 3 and len(xss.hosts) == 1


def test_exposure_changes_the_ranking():
    findings = [f("Telnet exposed", "critical", host="10.0.0.5"), f("XSS", "high", host="10.0.0.6")]
    internal = group_findings(findings)
    assert internal[0].title == "Telnet exposed"
    flipped = group_findings(findings, external_hosts={"10.0.0.6"})
    assert flipped[0].title == "XSS", "an exposed high should outrank an internal critical (12.0 vs 10.0 weight)"
    assert next(g for g in flipped if g.title == "XSS").exposed


def test_ranking_is_sorted_by_risk(findings):
    risks = [g.risk for g in group_findings(findings, {"192.0.2.10"})]
    assert risks == sorted(risks, reverse=True)


def test_group_takes_worst_severity():
    groups = group_findings([f("Same", "low"), f("Same", "high", host="10.0.0.2")])
    assert len(groups) == 1 and groups[0].severity == "high"


# ---------- actions and the approval gate ----------
@pytest.fixture()
def actions(findings):
    return propose_actions(group_findings(findings, {"192.0.2.10", "staging.example.test"}))


def test_priorities():
    groups = group_findings([f("A", "critical"), f("B", "high"), f("C", "medium"), f("D", "low"), f("E", "info")],
                            external_hosts=set())
    by_title = {g.title: priority_for(g) for g in groups}
    assert by_title == {"A": "P1", "B": "P2", "C": "P3", "D": None, "E": None}
    exposed = group_findings([f("B", "high", host="1.1.1.1")], {"1.1.1.1"})[0]
    assert priority_for(exposed) == "P1"


def test_only_actionable_groups_get_actions(actions):
    assert actions and all(a.kind in {"open_ticket", "notify_oncall"} for a in actions)
    assert not any("Suspicious Comments" in a.summary for a in actions)
    assert len({a.id for a in actions}) == len(actions)


def test_ticket_text_contains_fix_and_assets(findings):
    group = group_findings(findings)[0]
    ticket = render_ticket(group, "P1")
    assert "Suggested fix" in ticket and group.remediation in ticket and "Affected assets" in ticket


def test_deny_all_executes_nothing_and_logs_denials(tmp_path, actions):
    outcomes = Executor(tmp_path).run(actions, DenyAll())
    assert not any(o.approved for o in outcomes)
    assert not (tmp_path / "tickets").exists() and not (tmp_path / "notifications").exists()
    entries = [json.loads(line) for line in (tmp_path / "audit_log.jsonl").read_text().splitlines()]
    assert len(entries) == len(actions) and {e["decision"] for e in entries} == {"denied"}


def test_only_approved_ids_are_executed(tmp_path, actions):
    chosen = actions[0]
    outcomes = Executor(tmp_path).run(actions, ApproveIds({chosen.id}))
    written = list((tmp_path / "tickets").glob("*")) + list((tmp_path / "notifications").glob("*"))
    assert [p.stem for p in written] == [chosen.id]
    assert sum(o.approved for o in outcomes) == 1
    entries = [json.loads(line) for line in (tmp_path / "audit_log.jsonl").read_text().splitlines()]
    assert [e["action_id"] for e in entries if e["decision"] == "approved"] == [chosen.id]
    assert all(e["approver"] == "approve-ids" for e in entries)


def test_notification_drafts_are_marked_not_sent(tmp_path, actions):
    notify = next(a for a in actions if a.kind == "notify_oncall")
    Executor(tmp_path).run([notify], ApproveIds({notify.id}))
    assert "NOT SENT" in (tmp_path / "notifications" / f"{notify.id}.txt").read_text()


def test_interactive_approver_uses_each_answer(tmp_path, actions):
    answers = iter(["y", "n", "yes"])
    approver = Interactive(ask=lambda prompt: next(answers), show=lambda text: None)
    outcomes = Executor(tmp_path).run(actions[:3], approver)
    assert [o.approved for o in outcomes] == [True, False, True]


def test_audit_log_is_append_only_across_runs(tmp_path, actions):
    Executor(tmp_path).run(actions[:2], DenyAll())
    Executor(tmp_path).run(actions[:2], DenyAll())
    assert len((tmp_path / "audit_log.jsonl").read_text().splitlines()) == 4


# ---------- summaries ----------
def test_template_summary_mentions_top_issue_and_counts(findings):
    groups = group_findings(findings, {"staging.example.test"})
    text = TemplateSummarizer().summarize(groups)
    assert "38 findings" in text and groups[0].title in text and "internet-facing" in text
    assert TemplateSummarizer().summarize([]) == "No findings were reported."


def test_digest_never_contains_evidence_or_urls():
    group = group_findings([f("SQL Injection", "high", evidence="SECRET-TOKEN-123")])[0]
    assert "SECRET-TOKEN-123" not in json.dumps(digest([group]))
    assert "http" not in json.dumps(digest([group]))


def test_claude_summarizer_sends_digest_only(monkeypatch):
    seen = {}

    class Resp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"content": [{"type": "text", "text": "Fix SQL injection first."}]}

    def fake_post(url, headers, json, timeout):
        seen["prompt"] = json["messages"][0]["content"]
        return Resp()

    monkeypatch.setattr(summarizer_module.requests, "post", fake_post)
    group = group_findings([f("SQL Injection", "high", evidence="SECRET-TOKEN-123")])[0]
    assert ClaudeSummarizer(api_key="k", model="m").summarize([group]) == "Fix SQL injection first."
    assert "SQL Injection" in seen["prompt"] and "SECRET-TOKEN-123" not in seen["prompt"]


def test_claude_summarizer_requires_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(RuntimeError):
        ClaudeSummarizer()


# ---------- CLI end to end ----------
def test_cli_writes_report_and_executes_nothing_by_default(tmp_path, capsys):
    code = main([ZAP, NMAP, "--external", "192.0.2.10", "--out", str(tmp_path)])
    assert code == 0
    report = (tmp_path / "triage_report.md").read_text()
    assert "## Ranked issues" in report and "SQL Injection" in report
    assert not (tmp_path / "tickets").exists()
    assert "0 approved" in capsys.readouterr().out


def test_cli_approve_ids_creates_only_those_tickets(tmp_path, actions):
    target = next(a for a in actions if a.kind == "open_ticket")
    code = main([ZAP, NMAP, "--external", "192.0.2.10,staging.example.test", "--out", str(tmp_path),
                 "--approve-ids", target.id])
    assert code == 0
    assert [p.stem for p in (tmp_path / "tickets").glob("*.md")] == [target.id]


def test_cli_reports_bad_input(tmp_path, capsys):
    assert main([str(tmp_path / "nope.json"), "--out", str(tmp_path)]) == 3
    assert "error" in capsys.readouterr().err
