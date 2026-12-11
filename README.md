# Security Triage Agent

A scan produces hundreds of findings. This tool reads OWASP ZAP and Nmap results, merges duplicates, ranks the issues by risk, explains each ranking, suggests fixes, and drafts tickets. **A person approves every action before anything is executed.**

It is a defensive tool. It only reads report files you already have. It does not scan, probe or exploit anything.

## What it does

```
ZAP .json + Nmap .xml
  -> parse into findings                       (parsers.py)
  -> group the same issue across URLs/hosts    (scoring.py)
  -> score: severity x exposure x spread       (scoring.py)
  -> attach curated remediation advice         (knowledge.py)
  -> write ranked report + summary             (report.py, summarizer.py)
  -> propose tickets / on-call notices         (actions.py)
  -> human approval gate -> audit log -> draft files
```

Run on the included sample (38 findings from a fictional staging site and three hosts):

```bash
python -m triage samples/zap_report.json samples/nmap_scan.xml \
  --external 192.0.2.10,staging.example.test --out out
```

Result: 38 findings collapse into 22 distinct issues. The report ranks reflected XSS and SQL injection on the internet-facing staging site first, followed by exposed Telnet. 18 actions are proposed and 0 executed, because no one approved any.

## The approval gate

| Mode | Behaviour |
|---|---|
| default | Report only. Every proposed action is denied and logged. |
| `--interactive` | Shows each action and asks y/N. |
| `--approve-ids id1,id2` | Approves only the ids you list. |

Approved actions write a ticket draft (`out/tickets/`) or a notification draft marked `DRAFT, NOT SENT` (`out/notifications/`). Every decision, approved or denied, is appended to `out/audit_log.jsonl` with a timestamp, the action id and the approver. Real integrations (Jira, Slack) would plug in at `Executor._execute`, behind the same gate. The tests check that denied actions write no files and that only approved ids are executed.

## How the risk score works

`risk = severity weight x exposure x spread`, scaled to 0-100.

- Severity weights: critical 10, high 8, medium 5, low 2, info 0.5.
- Exposure: x1.5 for hosts you list with `--external`.
- Spread: +10% per extra occurrence of the same issue, capped at +90%.

The formula is simple on purpose, so a reviewer can verify any ranking by hand. Each group lists the reasons for its score in the report ("high severity", "on an internet-facing host", "seen 3 times").

## Optional Claude summary

```bash
export ANTHROPIC_API_KEY=...
python -m triage samples/zap_report.json --llm
```

Only a minimal digest (issue title, severity, counts, risk) is sent to the model. Raw evidence, URLs and parameters are never included, and a test enforces that. Ranking and approvals never depend on the model.

## Run the tests

```bash
pip install -r requirements.txt
python -m pytest        # 33 tests
```

## Limitations

- The Nmap rules are an illustrative list: a handful of risky services and a small end-of-life table. In production, match versions against a real vulnerability feed such as the NVD.
- Scores rank findings for attention. They are not CVSS scores and do not replace a security review.
- The Claude summarizer is tested with a mocked HTTP call, not against the live API.
- Nmap XML containing DTD or entity declarations is rejected to avoid XML expansion attacks.
