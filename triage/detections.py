"""Detection rules. Each rule turns events into findings mapped to MITRE ATT&CK.

Thresholds are deliberately simple and live in one place so they're easy to tune.
"""

import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .parsers import Event

THRESHOLDS = {
    "bruteforce_failures": 10,
    "bruteforce_window_min": 5,
    "spray_users": 5,
    "spray_window_min": 10,
    "compromise_prior_failures": 5,
    "scan_404s": 20,
    "scan_window_min": 5,
    "scan_sensitive_paths": 3,
}

MITRE = {
    "T1110.001": "Brute Force: Password Guessing",
    "T1110.003": "Brute Force: Password Spraying",
    "T1078": "Valid Accounts",
    "T1078.003": "Valid Accounts: Local Accounts",
    "T1595.002": "Active Scanning: Vulnerability Scanning",
    "T1595.003": "Active Scanning: Wordlist Scanning",
    "T1190": "Exploit Public-Facing Application",
    "T1083": "File and Directory Discovery",
}

SENSITIVE_PATHS = re.compile(
    r"(/\.env|/\.git/|/wp-admin|/wp-login|/phpmyadmin|/admin|/\.aws|/config\.php|/server-status|/actuator|/\.ssh)",
    re.IGNORECASE,
)
SQLI = re.compile(
    r"(union(\s|\+|/\*.*?\*/)+select|'\s*or\s*'?\d+'?\s*=\s*'?\d|\bor\s+1\s*=\s*1\b|sleep\(\d+\)|benchmark\(|information_schema|;\s*drop\s+table|--\s*$)",
    re.IGNORECASE,
)
XSS = re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=|<svg[^>]*on\w+=)", re.IGNORECASE)
TRAVERSAL = re.compile(r"(\.\./|\.\.\\|/etc/passwd|/proc/self|c:\\windows)", re.IGNORECASE)
SCANNER_UA = re.compile(r"(sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wpscan|nuclei|zgrab|feroxbuster)", re.IGNORECASE)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    ip: str
    first_seen: datetime
    last_seen: datetime
    count: int
    mitre: list[str]
    users: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "title": self.title,
            "severity": self.severity,
            "ip": self.ip,
            "internal_source": is_internal(self.ip),
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "count": self.count,
            "mitre": [{"id": t, "name": MITRE[t]} for t in self.mitre],
            "users": self.users,
            "evidence": self.evidence,
            "notes": self.notes,
        }


INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128")]


def is_internal(ip: str) -> bool:
    """RFC 1918 / loopback / ULA only. (ipaddress.is_private also counts test ranges.)"""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in INTERNAL_NETS)


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _by_ip(events: list[Event], source: str) -> dict[str, list[Event]]:
    out: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.source == source:
            out[e.ip].append(e)
    for evs in out.values():
        evs.sort(key=lambda e: e.ts)
    return out


def _max_in_window(events: list[Event], minutes: int, key=None) -> tuple[int, list[Event]]:
    """Largest number of events (or distinct key values) inside any sliding window."""
    best, best_slice, start = 0, [], 0
    window = timedelta(minutes=minutes)
    for end in range(len(events)):
        while events[end].ts - events[start].ts > window:
            start += 1
        chunk = events[start : end + 1]
        n = len({key(e) for e in chunk}) if key else len(chunk)
        if n > best:
            best, best_slice = n, chunk
    return best, best_slice


def _finding(rule, title, severity, ip, evs, mitre, users=None, notes=None) -> Finding:
    return Finding(
        rule=rule,
        title=title,
        severity=severity,
        ip=ip,
        first_seen=evs[0].ts,
        last_seen=evs[-1].ts,
        count=len(evs),
        mitre=mitre,
        users=sorted(set(users or [])),
        evidence=[e.raw for e in evs[:8]],
        notes=notes or [],
    )


# ---------- SSH ----------

def ssh_rules(events: list[Event]) -> list[Finding]:
    T = THRESHOLDS
    findings = []
    for ip, evs in _by_ip(events, "ssh").items():
        fails = [e for e in evs if e.action in ("failed", "invalid_user")]
        accepted = [e for e in evs if e.action == "accepted"]

        if fails:
            n_users, spray = _max_in_window(fails, T["spray_window_min"], key=lambda e: e.user)
            n_fail, burst = _max_in_window(fails, T["bruteforce_window_min"])
            if n_users >= T["spray_users"]:
                findings.append(_finding(
                    "ssh_password_spray", f"SSH password spraying across {n_users} accounts", "high",
                    ip, spray, ["T1110.003"], users=[e.user for e in spray],
                ))
            elif n_fail >= T["bruteforce_failures"]:
                findings.append(_finding(
                    "ssh_bruteforce", f"SSH brute force: {n_fail} failed logins in {T['bruteforce_window_min']} min",
                    "high", ip, burst, ["T1110.001"], users=[e.user for e in burst],
                ))

        for ok in accepted:
            prior = [e for e in fails if e.ts <= ok.ts]
            if len(prior) >= T["compromise_prior_failures"]:
                findings.append(_finding(
                    "ssh_success_after_failures",
                    f"Successful SSH login as '{ok.user}' after {len(prior)} failures from the same IP",
                    "critical", ip, prior[-5:] + [ok], ["T1110.001", "T1078"], users=[ok.user],
                    notes=["Likely compromised credentials. Treat the account and host as compromised until proven otherwise."],
                ))
            elif ok.user == "root":
                findings.append(_finding(
                    "ssh_root_login", "Direct SSH login as root", "medium", ip, [ok], ["T1078.003"],
                    users=["root"], notes=["Root login over SSH should normally be disabled (PermitRootLogin no)."],
                ))
    return findings


# ---------- Web ----------

def web_rules(events: list[Event]) -> list[Finding]:
    T = THRESHOLDS
    findings = []
    for ip, evs in _by_ip(events, "web").items():
        sqli = [e for e in evs if SQLI.search(e.path or "")]
        xss = [e for e in evs if XSS.search(e.path or "")]
        trav = [e for e in evs if TRAVERSAL.search(e.path or "")]
        scanner = [e for e in evs if SCANNER_UA.search(e.user_agent or "")]
        sensitive = [e for e in evs if SENSITIVE_PATHS.search(e.path or "")]
        notfound = [e for e in evs if e.status == 404]

        if sqli:
            hits = [e for e in sqli if e.status == 200]
            sev = "critical" if hits else "high"
            notes = [f"{len(hits)} injection attempts got HTTP 200: check whether data was returned."] if hits else []
            findings.append(_finding("web_sqli", f"SQL injection attempts ({_plural(len(sqli), 'request')})", sev, ip, sqli, ["T1190"], notes=notes))
        if trav:
            hits = [e for e in trav if e.status == 200]
            findings.append(_finding(
                "web_path_traversal", f"Path traversal / file read attempts ({_plural(len(trav), 'request')})",
                "critical" if hits else "high", ip, trav, ["T1190", "T1083"],
                notes=["A traversal request returned 200."] if hits else [],
            ))
        if xss:
            findings.append(_finding("web_xss", f"Cross-site scripting probes ({_plural(len(xss), 'request')})", "medium", ip, xss, ["T1190"]))

        n404, burst = _max_in_window(notfound, T["scan_window_min"]) if notfound else (0, [])
        distinct_sensitive = {SENSITIVE_PATHS.search(e.path).group(1).lower() for e in sensitive}
        if scanner or n404 >= T["scan_404s"] or len(distinct_sensitive) >= T["scan_sensitive_paths"]:
            tools = sorted({SCANNER_UA.search(e.user_agent).group(1).lower() for e in scanner})
            evid = scanner or sensitive or burst
            title = "Automated scanning"
            if tools:
                title += f" with {', '.join(tools)}"
            findings.append(_finding(
                "web_scan", title, "medium", ip, sorted(evid, key=lambda e: e.ts),
                ["T1595.002"] if tools else ["T1595.003"],
                notes=[f"{len(notfound)} requests got 404; probed: {', '.join(sorted(distinct_sensitive)) or 'n/a'}"],
            ))
    return findings


def correlate(findings: list[Finding]) -> None:
    """Same IP seen in both SSH and web findings: one actor working on several fronts."""
    by_ip = defaultdict(set)
    for f in findings:
        by_ip[f.ip].add(f.rule.split("_")[0])
    attack_ips = {f.ip for f in findings if f.rule != "web_scan"}
    for f in findings:
        if f.rule == "web_scan" and f.ip in attack_ips:
            f.notes.append("This IP didn't just scan: it also made exploitation or login attempts.")
            f.severity = "high"
        if by_ip[f.ip] >= {"ssh", "web"}:
            f.notes.append("The same IP also appears in findings from the other log source: likely one actor.")
            if f.severity == "medium":
                f.severity = "high"
        if is_internal(f.ip):
            f.notes.append("Source is an internal address: possible lateral movement or a compromised internal host.")


def dedupe(findings: list[Finding]) -> list[Finding]:
    """A brute force that led to a login is one story: keep the compromise finding, drop the plain one."""
    compromised = {f.ip for f in findings if f.rule == "ssh_success_after_failures"}
    return [f for f in findings if not (f.rule == "ssh_bruteforce" and f.ip in compromised)]


def detect(events: list[Event]) -> list[Finding]:
    findings = dedupe(ssh_rules(events) + web_rules(events))
    correlate(findings)
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.first_seen))
    return findings
