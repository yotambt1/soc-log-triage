# SOC Log Triage

[![CI](https://github.com/yotambt1/soc-log-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/yotambt1/soc-log-triage/actions/workflows/ci.yml) ![License: MIT](https://img.shields.io/badge/license-MIT-blue)

Finds attacks in SSH and web server logs, maps each one to MITRE ATT&CK, and gives every finding an analyst-style verdict (likely malicious, suspicious or likely benign) with concrete next steps. Detection is deterministic rules; the judgment call is made by Claude, with a rule-based playbook when there's no API key.

```mermaid
flowchart LR
  A[auth.log<br/>sshd] --> P[Parsers]
  W[access.log<br/>nginx/Apache] --> P
  P --> D[Detection rules<br/>thresholds + patterns]
  D --> C[Correlation<br/>same IP across sources,<br/>internal sources, dedupe]
  C --> T{Triage}
  T -->|API key| LLM[Claude: verdict,<br/>reasoning, actions]
  T -->|offline| PB[Playbooks per rule]
  LLM & PB --> R[Report<br/>Markdown · HTML · JSON]
```

**See a full report:** [`samples/report.md`](samples/report.md), generated from the sample logs in this repo.

## What it detects

| Rule | Source | Logic | MITRE ATT&CK | Severity |
|---|---|---|---|---|
| SSH brute force | auth | ≥10 failures from one IP in 5 min | T1110.001 | high |
| SSH password spraying | auth | one IP, ≥5 different usernames in 10 min | T1110.003 | high |
| **Login after failures** | auth | successful login from an IP with ≥5 prior failures | T1110.001, T1078 | **critical** |
| Root login | auth | `Accepted … for root` | T1078.003 | medium |
| SQL injection | web | `UNION SELECT`, `' OR 1=1`, `SLEEP()`, `information_schema` … | T1190 | high → critical on HTTP 200 |
| Path traversal | web | `../`, `/etc/passwd`, encoded variants | T1190, T1083 | high → critical on HTTP 200 |
| XSS probes | web | `<script`, `onerror=`, `javascript:` | T1190 | medium |
| Scanning | web | scanner user agents (nikto, sqlmap, gobuster…), 404 bursts, probes for `.env`, `.git`, admin panels | T1595.002 / .003 | medium |

**Correlation:**
- a brute force that ended in a login becomes one *compromise* finding
- a scanner that also tried exploits goes up to high
- an IP seen in both SSH and web logs is flagged as one actor
- an attack from an internal (RFC 1918) address is flagged as possible lateral movement

Normal traffic (admins logging in with keys, users browsing, the occasional mistyped password) stays quiet. The tests check that too.

## Triage

Each finding goes to Claude with its raw evidence lines. Claude has to judge only from that evidence, treat internet scanning as background noise unless something escalates, and suggest only defensive actions. It returns:

- **verdict** and **confidence**
- **reasoning** in 1–3 sentences
- **actions**: contain, rotate credentials, harden
- **what to verify next**: shell history, persistence (`authorized_keys`, cron, systemd), outbound connections…

Without `ANTHROPIC_API_KEY`, or if the call fails, a playbook per rule produces the same structure, so the report always comes out.

## Use it

```bash
pip install -r requirements.txt

# CLI
python -m triage --auth /var/log/auth.log --web /var/log/nginx/access.log --format html -o report.html
python -m triage --auth auth.log --format md --fail-on critical   # exit code 2 on critical findings (cron/CI)

# API
uvicorn triage.api:app --port 8090
curl -F auth=@auth.log -F web=@access.log "localhost:8090/analyze?format=md"

# Docker
docker build -t soc-log-triage .
docker run --rm -v $PWD/samples:/logs soc-log-triage python -m triage --auth /logs/auth.log --web /logs/access.log --year 2026
```
Syslog timestamps don't include a year, so pass `--year` for old logs.

## Sample data

`samples/generate.py` writes realistic logs with seven scenarios mixed into normal traffic:
- an SSH brute force
- a password spray over 8 accounts
- **a brute force that succeeds**, followed by web probing from the same IP
- a nikto scan
- sqlmap injection where one request returns 200
- path traversal attempts
- an internal root login

Attacker IPs are from the RFC 5737 documentation ranges.

## CI

- `ci.yml`: lint, 9 tests, triage of the sample logs (the HTML report is uploaded as an artifact), image push to GHCR
- `nightly-triage.yml`: an example of scheduled triage that writes the report to the job summary and fails the run on critical findings

## Limits and next steps
- Thresholds are static. Per-host baselines would cut noise on busy servers.
- More sources: Windows Security events (4625/4624), CloudTrail, firewall logs
- IP reputation enrichment (AbuseIPDB, GreyNoise), and output as Sigma rules or to a SIEM
