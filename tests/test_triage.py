import json
from datetime import datetime

from fastapi.testclient import TestClient

from triage import llm
from triage.__main__ import main
from triage.api import app
from triage.detections import detect, is_internal
from triage.parsers import parse_access_line, parse_auth, parse_auth_line
from triage.pipeline import run


def ssh(t, msg):
    return f"Dec 14 10:{t // 60:02d}:{t % 60:02d} web-01 sshd[1]: {msg}"


def web(t, ip, path, status=404, ua="curl/8"):
    path = path.replace(" ", "%20")  # as it appears in real access logs
    return f'{ip} - - [14/Dec/2026:10:{t // 60:02d}:{t % 60:02d} +0200] "GET {path} HTTP/1.1" {status} 100 "-" "{ua}"'


def rules(findings):
    return {(f.rule, f.ip) for f in findings}


def test_parsers():
    e = parse_auth_line(ssh(5, "Failed password for invalid user bob from 203.0.113.9 port 22 ssh2"), 2026)
    assert (e.action, e.user, e.ip, e.ts) == ("failed", "bob", "203.0.113.9", datetime(2026, 12, 14, 10, 0, 5))
    a = parse_auth_line(ssh(5, "Accepted publickey for dana from 10.0.0.5 port 22 ssh2"), 2026)
    assert (a.action, a.user) == ("accepted", "dana")
    w = parse_access_line(web(1, "1.2.3.4", "/p?id=1%27%20OR%201%3D1", 200))
    assert w.path == "/p?id=1' OR 1=1" and w.status == 200
    assert parse_auth_line("garbage", 2026) is None


def test_bruteforce_vs_noise():
    lines = [ssh(i, "Failed password for admin from 203.0.113.1 port 1 ssh2") for i in range(12)]
    lines += [ssh(i * 120, "Failed password for dana from 10.0.0.5 port 1 ssh2") for i in range(3)]  # typos
    assert rules(detect(parse_auth(lines, 2026))) == {("ssh_bruteforce", "203.0.113.1")}


def test_spray_and_compromise():
    users = ["root", "admin", "git", "test", "oracle", "ubuntu"]
    lines = [ssh(i * 10, f"Failed password for invalid user {u} from 198.51.100.2 port 1 ssh2") for i, u in enumerate(users)]
    lines += [ssh(200 + i, "Failed password for deploy from 192.0.2.7 port 1 ssh2") for i in range(6)]
    lines += [ssh(230, "Accepted password for deploy from 192.0.2.7 port 1 ssh2")]
    found = detect(parse_auth(lines, 2026))
    assert rules(found) == {("ssh_password_spray", "198.51.100.2"), ("ssh_success_after_failures", "192.0.2.7")}
    assert found[0].severity == "critical"  # sorted: compromise first


def test_web_attacks_and_correlation():
    lines = [web(1, "198.51.100.9", "/items?id=1 UNION SELECT password FROM users", 200, ua="sqlmap/1.8")]
    lines += [web(2, "198.51.100.9", "/download?f=../../etc/passwd", 400)]
    lines += [web(3 + i, "203.0.113.5", p) for i, p in enumerate(["/.env", "/.git/config", "/wp-admin", "/phpmyadmin"])]
    lines += [web(10, "203.0.113.6", "/search?q=<script>alert(1)</script>", 200)]
    found = {f.rule + "@" + f.ip: f for f in detect([parse_access_line(x) for x in lines])}
    assert found["web_sqli@198.51.100.9"].severity == "critical"  # got a 200
    assert "web_path_traversal@198.51.100.9" in found
    assert found["web_scan@198.51.100.9"].severity == "high"  # scanner that also attacked
    assert found["web_scan@203.0.113.5"].severity == "medium"
    assert "web_xss@203.0.113.6" in found


def test_internal_ranges():
    assert is_internal("10.1.2.3") and is_internal("192.168.1.1")
    assert not is_internal("203.0.113.5") and not is_internal("8.8.8.8")


def test_sample_logs_end_to_end(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    auth = open("samples/auth.log").readlines()
    access = open("samples/access.log").readlines()
    report, _ = run(auth, access, fmt="json", year=2026)
    got = {(f["rule"], f["ip"]) for f in report["findings"]}
    assert ("ssh_success_after_failures", "192.0.2.77") in got
    assert ("ssh_password_spray", "198.51.100.23") in got
    assert ("web_sqli", "198.51.100.150") in got
    assert ("ssh_root_login", "10.0.4.12") in got
    assert not any(ip.startswith("84.") for _, ip in got)  # normal visitors stay quiet
    assert "192.0.2.77" in report["summary"]["malicious_ips"]


def test_llm_falls_back(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "bad")

    class Boom:
        def __init__(self, *a, **k):
            raise RuntimeError("no network")

    import anthropic
    monkeypatch.setattr(anthropic, "Anthropic", Boom)
    verdicts, engine = llm.triage([{"rule": "web_scan", "ip": "1.2.3.4", "severity": "medium", "internal_source": False}])
    assert engine == "offline" and verdicts[0]["verdict"] == "likely_benign"


def test_cli_fail_on(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    out = tmp_path / "r.json"
    code = main(["--auth", "samples/auth.log", "--web", "samples/access.log", "--year", "2026",
                 "--format", "json", "-o", str(out), "--fail-on", "critical"])
    assert code == 2
    assert json.loads(out.read_text())["summary"]["findings"] >= 8


def test_api_upload(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    c = TestClient(app)
    with open("samples/auth.log", "rb") as fh:
        r = c.post("/analyze?year=2026", files={"auth": ("auth.log", fh)})
    assert r.status_code == 200 and r.json()["summary"]["findings"] >= 3
    assert c.post("/analyze").status_code == 400
