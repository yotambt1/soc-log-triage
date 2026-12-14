"""Parse SSH auth logs (syslog) and web access logs (nginx/Apache combined) into events."""

import re
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import unquote_plus


@dataclass
class Event:
    ts: datetime
    source: str  # "ssh" | "web"
    ip: str
    action: str  # ssh: failed | accepted | invalid_user ; web: request
    user: str | None = None
    method: str | None = None
    path: str | None = None
    status: int | None = None
    size: int | None = None
    user_agent: str | None = None
    raw: str = field(default="", repr=False)


# Dec 14 10:00:01 web-01 sshd[1234]: Failed password for invalid user admin from 1.2.3.4 port 5555 ssh2
SYSLOG = re.compile(r"^(?P<ts>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) sshd\[\d+\]: (?P<msg>.*)$")
FAILED = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+)")
ACCEPTED = re.compile(r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+)")
INVALID = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[\d.a-fA-F:]+)")

# 1.2.3.4 - - [14/Dec/2026:10:00:01 +0200] "GET /path HTTP/1.1" 404 153 "-" "curl/8.0"
COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)(?: "[^"]*" "(?P<ua>[^"]*)")?'
)


def parse_auth_line(line: str, year: int) -> Event | None:
    m = SYSLOG.match(line.strip())
    if not m:
        return None
    ts = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S")
    msg = m["msg"]
    if f := FAILED.search(msg):
        return Event(ts, "ssh", f["ip"], "failed", user=f["user"], raw=line.rstrip())
    if a := ACCEPTED.search(msg):
        return Event(ts, "ssh", a["ip"], "accepted", user=a["user"], method=a["method"], raw=line.rstrip())
    if i := INVALID.search(msg):
        return Event(ts, "ssh", i["ip"], "invalid_user", user=i["user"] or "(empty)", raw=line.rstrip())
    return None


def parse_access_line(line: str) -> Event | None:
    m = COMBINED.match(line.strip())
    if not m:
        return None
    ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
    return Event(
        ts,
        "web",
        m["ip"],
        "request",
        method=m["method"],
        path=unquote_plus(m["path"]),
        status=int(m["status"]),
        size=0 if m["size"] == "-" else int(m["size"]),
        user_agent=m["ua"] or "",
        raw=line.rstrip(),
    )


def parse_auth(lines, year: int | None = None) -> list[Event]:
    year = year or datetime.now().year
    return [e for line in lines if (e := parse_auth_line(line, year))]


def parse_access(lines) -> list[Event]:
    return [e for line in lines if (e := parse_access_line(line))]
