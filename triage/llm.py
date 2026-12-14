"""AI triage of findings: a verdict, the reasoning and what to do next.

Claude gets each finding with its raw evidence lines and the rest of the
picture (other findings, same-IP activity). Without ANTHROPIC_API_KEY, or if
the call fails, a playbook per rule gives a solid analyst-style answer.
"""

import json
import os
import re

MODEL = os.getenv("LLM_MODEL", "claude-sonnet-5-5")

SYSTEM = """You are a Tier-2 SOC analyst reviewing detections from SSH and web server logs.
For each finding decide how worried the team should be and what to do.

Rules:
- Judge only from the evidence lines and context given. Say when something can't be told from logs.
- Scanning from the internet is constant background noise: don't overreact unless it succeeded or escalated.
- A success after failures, an HTTP 200 on an exploit attempt, or an internal source changes the picture.
- Actions must be concrete and defensive (contain, verify, harden). Never suggest attacking back.

Reply with JSON only: a list with one object per finding, same order:
[{"rule": "...", "ip": "...", "verdict": "likely_malicious|suspicious|likely_benign",
  "confidence": "low|medium|high", "reasoning": "1-3 sentences",
  "actions": ["...", "..."], "check": ["what to verify next", "..."]}]"""

PLAYBOOK = {
    "ssh_bruteforce": {
        "verdict": "likely_malicious",
        "reasoning": "Many failed logins from one source in a short window: automated password guessing. No successful login from this IP was seen.",
        "actions": [
            "Block the source IP at the firewall / security group (or let fail2ban do it).",
            "Make sure password authentication is disabled for SSH (keys only).",
        ],
        "check": ["Any successful login from this IP or its /24 later on?", "Are the targeted usernames real accounts?"],
    },
    "ssh_password_spray": {
        "verdict": "likely_malicious",
        "reasoning": "One source tried many different usernames: password spraying, typically a common password against a user list.",
        "actions": [
            "Block the source IP.",
            "Check which targeted usernames exist; force password resets and enforce MFA for them.",
        ],
        "check": ["Did any of the targeted accounts log in successfully from anywhere unusual afterwards?"],
    },
    "ssh_success_after_failures": {
        "verdict": "likely_malicious",
        "reasoning": "A successful login followed a run of failures from the same IP: the attacker probably guessed the password.",
        "actions": [
            "Escalate now: treat as an incident.",
            "Disable the account and kill its active sessions (`pkill -u <user>`, check `who`/`last`).",
            "Isolate the host or restrict its network access until it's checked.",
            "Rotate the password and any keys/secrets on the host.",
        ],
        "check": [
            "Commands run after login (shell history, auditd).",
            "Persistence: new users, ~/.ssh/authorized_keys, cron jobs, systemd units.",
            "Outbound connections from the host after the login time.",
        ],
    },
    "ssh_root_login": {
        "verdict": "suspicious",
        "reasoning": "Direct root login over SSH. It may be legitimate admin work, but it's poor practice and hides who acted.",
        "actions": ["Confirm with the team who logged in.", "Set `PermitRootLogin no` and use named accounts with sudo."],
        "check": ["Is this source IP a known admin/VPN address?"],
    },
    "web_sqli": {
        "verdict": "likely_malicious",
        "reasoning": "Request parameters contain SQL injection payloads. If any returned 200 with unusual response sizes, data may have leaked.",
        "actions": [
            "Block the IP at the WAF / load balancer.",
            "Review the targeted endpoint: parameterized queries, input validation.",
        ],
        "check": ["Response sizes of the 200s vs normal requests.", "Database logs for errors or unusual queries at those times."],
    },
    "web_path_traversal": {
        "verdict": "likely_malicious",
        "reasoning": "Requests try to read files outside the web root (../, /etc/passwd).",
        "actions": ["Block the IP.", "Verify the app normalizes paths and doesn't serve files from user input."],
        "check": ["Did any traversal request return 200 with a non-error body size?"],
    },
    "web_xss": {
        "verdict": "suspicious",
        "reasoning": "Script payloads in URLs: probing for reflected XSS. Usually part of automated scanning.",
        "actions": ["Confirm output encoding on the targeted pages.", "Make sure a Content-Security-Policy header is set."],
        "check": ["Did the payload appear in any 200 response (reflected)?"],
    },
    "web_scan": {
        "verdict": "likely_benign",
        "reasoning": "Automated scanning for common files and admin panels. Internet-facing servers see this constantly; it matters only if something was found.",
        "actions": ["Rate-limit or block the IP at the edge if noisy.", "Make sure none of the probed paths actually exist publicly (.env, .git, admin panels)."],
        "check": ["Any probed path that returned 200?"],
    },
}


def offline_triage(findings: list[dict]) -> list[dict]:
    out = []
    for f in findings:
        p = dict(PLAYBOOK.get(f["rule"], {
            "verdict": "suspicious", "reasoning": "No playbook for this rule.", "actions": [], "check": [],
        }))
        if f["rule"] == "web_scan" and f["severity"] in ("high", "critical"):
            p["verdict"] = "suspicious"
            p["reasoning"] += " This IP also shows up in other findings, so it's not just background noise."
        if f.get("internal_source"):
            # attack patterns from inside the network are worse than the same thing from the internet
            if f["rule"] not in ("ssh_root_login",):
                p["verdict"] = "likely_malicious"
                p["reasoning"] += " The source is inside the network, which points to a compromised internal host."
            p["check"] = ["Which internal host owns this IP, and who was using it at that time?"] + p["check"]
        out.append({"rule": f["rule"], "ip": f["ip"], "confidence": "medium", **p})
    return out


def _parse(text: str) -> list[dict]:
    m = re.search(r"\[.*\]", text, re.DOTALL)
    if not m:
        raise ValueError("no JSON list in reply")
    return json.loads(m.group(0))


def triage(findings: list[dict]) -> tuple[list[dict], str]:
    if not findings:
        return [], "none"
    if not os.getenv("ANTHROPIC_API_KEY"):
        return offline_triage(findings), "offline"
    try:
        import anthropic

        client = anthropic.Anthropic()
        msg = client.messages.create(
            model=MODEL,
            max_tokens=4000,
            system=SYSTEM,
            messages=[{"role": "user", "content": json.dumps(findings, indent=2)}],
        )
        text = "".join(b.text for b in msg.content if getattr(b, "type", "") == "text")
        result = _parse(text)
        if len(result) != len(findings):
            raise ValueError("model returned a different number of verdicts")
        return result, MODEL
    except Exception:  # noqa: BLE001  the report must still come out
        return offline_triage(findings), "offline"
