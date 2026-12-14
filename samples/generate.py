"""Generate realistic sample logs with embedded attack scenarios.

Attacker IPs use documentation ranges (RFC 5737), so nothing here points at a real host.

Scenarios:
  1. SSH brute force on 'admin' from 203.0.113.45 (no success)
  2. SSH password spray over 8 accounts from 198.51.100.23
  3. Brute force on 'deploy' that SUCCEEDS from 192.0.2.77 (compromise), same IP later probes the web app
  4. Web scan with nikto from 203.0.113.99
  5. SQL injection against /products, one request returns 200
  6. Path traversal attempts
  7. Internal host 10.0.4.12 logs in as root
plus normal traffic from office IPs.
"""

import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(7)
BASE = datetime(2026, 12, 14, 9, 0, 0)
OUT = Path(__file__).parent
auth, web = [], []


def sshd(ts, msg):
    auth.append((ts, f"{ts:%b %d %H:%M:%S} web-01 sshd[{random.randint(1000, 65000)}]: {msg}"))


def req(ts, ip, path, status, size=None, ua="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) Safari/605.1.15", method="GET"):
    size = size if size is not None else random.randint(300, 9000)
    web.append((ts, f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S} +0200] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'))


# --- normal activity
staff = {"10.0.1.15": "yotam", "10.0.1.22": "dana", "10.0.2.8": "ops"}
for _ in range(40):
    ts = BASE + timedelta(minutes=random.randint(0, 240))
    ip, user = random.choice(list(staff.items()))
    sshd(ts, f"Accepted publickey for {user} from {ip} port {random.randint(40000, 60000)} ssh2: ED25519 SHA256:abc")
for _ in range(600):
    ts = BASE + timedelta(seconds=random.randint(0, 4 * 3600))
    ip = f"10.0.{random.randint(1, 3)}.{random.randint(2, 250)}" if random.random() < 0.3 else f"84.{random.randint(100, 200)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
    path = random.choice(["/", "/products", "/products/p-100", "/cart", "/static/app.js", "/static/style.css", "/login", "/api/orders"])
    req(ts, ip, path, random.choice([200] * 20 + [304, 404]))

# 1. brute force, no success
t = BASE + timedelta(minutes=20)
for i in range(60):
    sshd(t + timedelta(seconds=i * 3), f"Failed password for admin from 203.0.113.45 port {50000 + i} ssh2")

# 2. password spray
t = BASE + timedelta(minutes=45)
for i, user in enumerate(["root", "admin", "ubuntu", "test", "oracle", "postgres", "git", "jenkins"]):
    sshd(t + timedelta(seconds=i * 20), f"Invalid user {user} from 198.51.100.23 port {41000 + i}")
    sshd(t + timedelta(seconds=i * 20 + 1), f"Failed password for invalid user {user} from 198.51.100.23 port {41000 + i} ssh2")

# 3. brute force that succeeds -> compromise
t = BASE + timedelta(minutes=90)
for i in range(14):
    sshd(t + timedelta(seconds=i * 6), f"Failed password for deploy from 192.0.2.77 port {33000 + i} ssh2")
sshd(t + timedelta(seconds=90), "Accepted password for deploy from 192.0.2.77 port 33099 ssh2")
for i, p in enumerate(["/.env", "/.git/config", "/admin", "/api/orders?id=1%27%20OR%201%3D1--"]):
    req(t + timedelta(minutes=5, seconds=i * 4), "192.0.2.77", p, 404 if i < 3 else 200)

# 4. nikto scan
t = BASE + timedelta(minutes=120)
paths = ["/admin", "/wp-admin/", "/wp-login.php", "/phpmyadmin/", "/.env", "/.git/HEAD", "/server-status", "/config.php", "/backup.zip", "/old/"]
for i in range(80):
    req(t + timedelta(seconds=i), "203.0.113.99", random.choice(paths) + ("" if i % 3 else f"?x={i}"), 404, 162,
        ua="Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000123)")

# 5. SQL injection
t = BASE + timedelta(minutes=150)
payloads = ["1' OR '1'='1", "1 UNION SELECT username,password FROM users--", "1 AND SLEEP(5)", "1; DROP TABLE orders", "1' UNION SELECT table_name FROM information_schema.tables--"]
for i, pl in enumerate(payloads):
    status = 200 if i == 1 else 500
    req(t + timedelta(seconds=i * 7), "198.51.100.150", "/products?id=" + pl.replace(" ", "%20").replace("'", "%27"), status,
        size=48213 if status == 200 else 512, ua="sqlmap/1.8.2#stable (https://sqlmap.org)")

# 6. path traversal
t = BASE + timedelta(minutes=170)
for i, p in enumerate(["/download?file=../../../../etc/passwd", "/static/..%2f..%2f..%2fetc/passwd", "/download?file=..\\..\\windows\\win.ini"]):
    req(t + timedelta(seconds=i * 5), "203.0.113.200", p, 400, 120, ua="curl/8.4.0")

# 7. internal root login
sshd(BASE + timedelta(minutes=200), "Accepted password for root from 10.0.4.12 port 51515 ssh2")

(OUT / "auth.log").write_text("\n".join(line for _, line in sorted(auth)) + "\n")
(OUT / "access.log").write_text("\n".join(line for _, line in sorted(web)) + "\n")
print(f"wrote {len(auth)} auth lines, {len(web)} access lines")
