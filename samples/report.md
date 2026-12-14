# SOC log triage report

Generated 2026-12-14T19:11:46 · triage engine: `offline` · 132 SSH events, 692 web requests analyzed

## Summary

- **10 findings**: 3 critical, 5 high, 2 medium
- IPs to block: `192.0.2.77`, `198.51.100.150`, `198.51.100.23`, `203.0.113.200`, `203.0.113.45`

| # | Severity | Finding | Source IP | MITRE ATT&CK | Verdict |
|---|---|---|---|---|---|
| 1 | CRITICAL | Successful SSH login as 'deploy' after 14 failures from the same IP | `192.0.2.77` | T1110.001, T1078 | 🔴 Likely malicious |
| 2 | CRITICAL | SQL injection attempts (1 request) | `192.0.2.77` | T1190 | 🔴 Likely malicious |
| 3 | CRITICAL | SQL injection attempts (5 requests) | `198.51.100.150` | T1190 | 🔴 Likely malicious |
| 4 | HIGH | SSH brute force: 60 failed logins in 5 min | `203.0.113.45` | T1110.001 | 🔴 Likely malicious |
| 5 | HIGH | SSH password spraying across 8 accounts | `198.51.100.23` | T1110.003 | 🔴 Likely malicious |
| 6 | HIGH | Automated scanning | `192.0.2.77` | T1595.003 | 🟠 Suspicious |
| 7 | HIGH | Automated scanning with sqlmap | `198.51.100.150` | T1595.002 | 🟠 Suspicious |
| 8 | HIGH | Path traversal / file read attempts (3 requests) | `203.0.113.200` | T1190, T1083 | 🔴 Likely malicious |
| 9 | MEDIUM | Automated scanning with nikto | `203.0.113.99` | T1595.002 | 🟢 Likely benign |
| 10 | MEDIUM | Direct SSH login as root | `10.0.4.12` | T1078.003 | 🟠 Suspicious |

## 1. Successful SSH login as 'deploy' after 14 failures from the same IP

**Severity:** CRITICAL · **Source:** `192.0.2.77` · **Window:** 2026-12-14 10:30:54 → 2026-12-14 10:31:30 · **Events:** 6

**MITRE ATT&CK:** [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Brute Force: Password Guessing, [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts

**Accounts:** `deploy`

**Verdict:** 🔴 Likely malicious (medium confidence)

A successful login followed a run of failures from the same IP: the attacker probably guessed the password.

> ⚠️ Likely compromised credentials. Treat the account and host as compromised until proven otherwise.

> ⚠️ The same IP also appears in findings from the other log source: likely one actor.

**Actions**

- [ ] Escalate now: treat as an incident.
- [ ] Disable the account and kill its active sessions (`pkill -u <user>`, check `who`/`last`).
- [ ] Isolate the host or restrict its network access until it's checked.
- [ ] Rotate the password and any keys/secrets on the host.

**Verify next**

- Commands run after login (shell history, auditd).
- Persistence: new users, ~/.ssh/authorized_keys, cron jobs, systemd units.
- Outbound connections from the host after the login time.

<details><summary>Evidence</summary>

```
Dec 14 10:30:54 web-01 sshd[9409]: Failed password for deploy from 192.0.2.77 port 33009 ssh2
Dec 14 10:31:00 web-01 sshd[56703]: Failed password for deploy from 192.0.2.77 port 33010 ssh2
Dec 14 10:31:06 web-01 sshd[8134]: Failed password for deploy from 192.0.2.77 port 33011 ssh2
Dec 14 10:31:12 web-01 sshd[35622]: Failed password for deploy from 192.0.2.77 port 33012 ssh2
Dec 14 10:31:18 web-01 sshd[37924]: Failed password for deploy from 192.0.2.77 port 33013 ssh2
Dec 14 10:31:30 web-01 sshd[17465]: Accepted password for deploy from 192.0.2.77 port 33099 ssh2
```
</details>

## 2. SQL injection attempts (1 request)

**Severity:** CRITICAL · **Source:** `192.0.2.77` · **Window:** 2026-12-14 10:35:12 → 2026-12-14 10:35:12 · **Events:** 1

**MITRE ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application

**Verdict:** 🔴 Likely malicious (medium confidence)

Request parameters contain SQL injection payloads. If any returned 200 with unusual response sizes, data may have leaked.

> ⚠️ 1 injection attempts got HTTP 200: check whether data was returned.

> ⚠️ The same IP also appears in findings from the other log source: likely one actor.

**Actions**

- [ ] Block the IP at the WAF / load balancer.
- [ ] Review the targeted endpoint: parameterized queries, input validation.

**Verify next**

- Response sizes of the 200s vs normal requests.
- Database logs for errors or unusual queries at those times.

<details><summary>Evidence</summary>

```
192.0.2.77 - - [14/Dec/2026:10:35:12 +0200] "GET /api/orders?id=1%27%20OR%201%3D1-- HTTP/1.1" 200 6096 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) Safari/605.1.15"
```
</details>

## 3. SQL injection attempts (5 requests)

**Severity:** CRITICAL · **Source:** `198.51.100.150` · **Window:** 2026-12-14 11:30:00 → 2026-12-14 11:30:28 · **Events:** 5

**MITRE ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application

**Verdict:** 🔴 Likely malicious (medium confidence)

Request parameters contain SQL injection payloads. If any returned 200 with unusual response sizes, data may have leaked.

> ⚠️ 1 injection attempts got HTTP 200: check whether data was returned.

**Actions**

- [ ] Block the IP at the WAF / load balancer.
- [ ] Review the targeted endpoint: parameterized queries, input validation.

**Verify next**

- Response sizes of the 200s vs normal requests.
- Database logs for errors or unusual queries at those times.

<details><summary>Evidence</summary>

```
198.51.100.150 - - [14/Dec/2026:11:30:00 +0200] "GET /products?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 500 512 "-" "sqlmap/1.8.2#stable (https://sqlmap.org)"
198.51.100.150 - - [14/Dec/2026:11:30:07 +0200] "GET /products?id=1%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 200 48213 "-" "sqlmap/1.8.2#stable (https://sqlmap.org)"
198.51.100.150 - - [14/Dec/2026:11:30:14 +0200] "GET /products?id=1%20AND%20SLEEP(5) HTTP/1.1" 500 512 "-" "sqlmap/1.8.2#stable (https://sqlmap.org)"
198.51.100.150 - - [14/Dec/2026:11:30:21 +0200] "GET /products?id=1;%20DROP%20TABLE%20orders HTTP/1.1" 500 512 "-" "sqlmap/1.8.2#stable (https://sqlmap.org)"
198.51.100.150 - - [14/Dec/2026:11:30:28 +0200] "GET /products?id=1%27%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables-- HTTP/1.1" 500 512 "-" "sqlmap/1.8.2#stable (https://sqlmap.org)"
```
</details>

## 4. SSH brute force: 60 failed logins in 5 min

**Severity:** HIGH · **Source:** `203.0.113.45` · **Window:** 2026-12-14 09:20:00 → 2026-12-14 09:22:57 · **Events:** 60

**MITRE ATT&CK:** [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Brute Force: Password Guessing

**Accounts:** `admin`

**Verdict:** 🔴 Likely malicious (medium confidence)

Many failed logins from one source in a short window: automated password guessing. No successful login from this IP was seen.

**Actions**

- [ ] Block the source IP at the firewall / security group (or let fail2ban do it).
- [ ] Make sure password authentication is disabled for SSH (keys only).

**Verify next**

- Any successful login from this IP or its /24 later on?
- Are the targeted usernames real accounts?

<details><summary>Evidence</summary>

```
Dec 14 09:20:00 web-01 sshd[6010]: Failed password for admin from 203.0.113.45 port 50000 ssh2
Dec 14 09:20:03 web-01 sshd[49234]: Failed password for admin from 203.0.113.45 port 50001 ssh2
Dec 14 09:20:06 web-01 sshd[59812]: Failed password for admin from 203.0.113.45 port 50002 ssh2
Dec 14 09:20:09 web-01 sshd[34830]: Failed password for admin from 203.0.113.45 port 50003 ssh2
Dec 14 09:20:12 web-01 sshd[2083]: Failed password for admin from 203.0.113.45 port 50004 ssh2
Dec 14 09:20:15 web-01 sshd[29745]: Failed password for admin from 203.0.113.45 port 50005 ssh2
Dec 14 09:20:18 web-01 sshd[51949]: Failed password for admin from 203.0.113.45 port 50006 ssh2
Dec 14 09:20:21 web-01 sshd[13956]: Failed password for admin from 203.0.113.45 port 50007 ssh2
```
</details>

## 5. SSH password spraying across 8 accounts

**Severity:** HIGH · **Source:** `198.51.100.23` · **Window:** 2026-12-14 09:45:00 → 2026-12-14 09:47:20 · **Events:** 15

**MITRE ATT&CK:** [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Brute Force: Password Spraying

**Accounts:** `admin`, `git`, `jenkins`, `oracle`, `postgres`, `root`, `test`, `ubuntu`

**Verdict:** 🔴 Likely malicious (medium confidence)

One source tried many different usernames: password spraying, typically a common password against a user list.

**Actions**

- [ ] Block the source IP.
- [ ] Check which targeted usernames exist; force password resets and enforce MFA for them.

**Verify next**

- Did any of the targeted accounts log in successfully from anywhere unusual afterwards?

<details><summary>Evidence</summary>

```
Dec 14 09:45:00 web-01 sshd[59915]: Invalid user root from 198.51.100.23 port 41000
Dec 14 09:45:01 web-01 sshd[2925]: Failed password for invalid user root from 198.51.100.23 port 41000 ssh2
Dec 14 09:45:20 web-01 sshd[53722]: Invalid user admin from 198.51.100.23 port 41001
Dec 14 09:45:21 web-01 sshd[47738]: Failed password for invalid user admin from 198.51.100.23 port 41001 ssh2
Dec 14 09:45:40 web-01 sshd[30822]: Invalid user ubuntu from 198.51.100.23 port 41002
Dec 14 09:45:41 web-01 sshd[51640]: Failed password for invalid user ubuntu from 198.51.100.23 port 41002 ssh2
Dec 14 09:46:00 web-01 sshd[7694]: Invalid user test from 198.51.100.23 port 41003
Dec 14 09:46:01 web-01 sshd[23474]: Failed password for invalid user test from 198.51.100.23 port 41003 ssh2
```
</details>

## 6. Automated scanning

**Severity:** HIGH · **Source:** `192.0.2.77` · **Window:** 2026-12-14 10:35:00 → 2026-12-14 10:35:08 · **Events:** 3

**MITRE ATT&CK:** [T1595.003](https://attack.mitre.org/techniques/T1595/003/) Active Scanning: Wordlist Scanning

**Verdict:** 🟠 Suspicious (medium confidence)

Automated scanning for common files and admin panels. Internet-facing servers see this constantly; it matters only if something was found. This IP also shows up in other findings, so it's not just background noise.

> ⚠️ 3 requests got 404; probed: /.env, /.git/, /admin

> ⚠️ This IP didn't just scan: it also made exploitation or login attempts.

> ⚠️ The same IP also appears in findings from the other log source: likely one actor.

**Actions**

- [ ] Rate-limit or block the IP at the edge if noisy.
- [ ] Make sure none of the probed paths actually exist publicly (.env, .git, admin panels).

**Verify next**

- Any probed path that returned 200?

<details><summary>Evidence</summary>

```
192.0.2.77 - - [14/Dec/2026:10:35:00 +0200] "GET /.env HTTP/1.1" 404 8622 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) Safari/605.1.15"
192.0.2.77 - - [14/Dec/2026:10:35:04 +0200] "GET /.git/config HTTP/1.1" 404 6671 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) Safari/605.1.15"
192.0.2.77 - - [14/Dec/2026:10:35:08 +0200] "GET /admin HTTP/1.1" 404 3728 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) Safari/605.1.15"
```
</details>

## 7. Automated scanning with sqlmap

**Severity:** HIGH · **Source:** `198.51.100.150` · **Window:** 2026-12-14 11:30:00 → 2026-12-14 11:30:28 · **Events:** 5

**MITRE ATT&CK:** [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Active Scanning: Vulnerability Scanning

**Verdict:** 🟠 Suspicious (medium confidence)

Automated scanning for common files and admin panels. Internet-facing servers see this constantly; it matters only if something was found. This IP also shows up in other findings, so it's not just background noise.

> ⚠️ 0 requests got 404; probed: n/a

> ⚠️ This IP didn't just scan: it also made exploitation or login attempts.

**Actions**

- [ ] Rate-limit or block the IP at the edge if noisy.
- [ ] Make sure none of the probed paths actually exist publicly (.env, .git, admin panels).

**Verify next**

- Any probed path that returned 200?

<details><summary>Evidence</summary>

```
198.51.100.150 - - [14/Dec/2026:11:30:00 +0200] "GET /products?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 500 512 "-" "sqlmap/1.8.2#stable (https://sqlmap.org)"
198.51.100.150 - - [14/Dec/2026:11:30:07 +0200] "GET /products?id=1%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 200 48213 "-" "sqlmap/1.8.2#stable (https://sqlmap.org)"
198.51.100.150 - - [14/Dec/2026:11:30:14 +0200] "GET /products?id=1%20AND%20SLEEP(5) HTTP/1.1" 500 512 "-" "sqlmap/1.8.2#stable (https://sqlmap.org)"
198.51.100.150 - - [14/Dec/2026:11:30:21 +0200] "GET /products?id=1;%20DROP%20TABLE%20orders HTTP/1.1" 500 512 "-" "sqlmap/1.8.2#stable (https://sqlmap.org)"
198.51.100.150 - - [14/Dec/2026:11:30:28 +0200] "GET /products?id=1%27%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables-- HTTP/1.1" 500 512 "-" "sqlmap/1.8.2#stable (https://sqlmap.org)"
```
</details>

## 8. Path traversal / file read attempts (3 requests)

**Severity:** HIGH · **Source:** `203.0.113.200` · **Window:** 2026-12-14 11:50:00 → 2026-12-14 11:50:10 · **Events:** 3

**MITRE ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application, [T1083](https://attack.mitre.org/techniques/T1083/) File and Directory Discovery

**Verdict:** 🔴 Likely malicious (medium confidence)

Requests try to read files outside the web root (../, /etc/passwd).

**Actions**

- [ ] Block the IP.
- [ ] Verify the app normalizes paths and doesn't serve files from user input.

**Verify next**

- Did any traversal request return 200 with a non-error body size?

<details><summary>Evidence</summary>

```
203.0.113.200 - - [14/Dec/2026:11:50:00 +0200] "GET /download?file=../../../../etc/passwd HTTP/1.1" 400 120 "-" "curl/8.4.0"
203.0.113.200 - - [14/Dec/2026:11:50:05 +0200] "GET /static/..%2f..%2f..%2fetc/passwd HTTP/1.1" 400 120 "-" "curl/8.4.0"
203.0.113.200 - - [14/Dec/2026:11:50:10 +0200] "GET /download?file=..\..\windows\win.ini HTTP/1.1" 400 120 "-" "curl/8.4.0"
```
</details>

## 9. Automated scanning with nikto

**Severity:** MEDIUM · **Source:** `203.0.113.99` · **Window:** 2026-12-14 11:00:00 → 2026-12-14 11:01:19 · **Events:** 80

**MITRE ATT&CK:** [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Active Scanning: Vulnerability Scanning

**Verdict:** 🟢 Likely benign (medium confidence)

Automated scanning for common files and admin panels. Internet-facing servers see this constantly; it matters only if something was found.

> ⚠️ 80 requests got 404; probed: /.env, /.git/, /admin, /config.php, /phpmyadmin, /server-status, /wp-admin, /wp-login

**Actions**

- [ ] Rate-limit or block the IP at the edge if noisy.
- [ ] Make sure none of the probed paths actually exist publicly (.env, .git, admin panels).

**Verify next**

- Any probed path that returned 200?

<details><summary>Evidence</summary>

```
203.0.113.99 - - [14/Dec/2026:11:00:00 +0200] "GET /.env?x=0 HTTP/1.1" 404 162 "-" "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000123)"
203.0.113.99 - - [14/Dec/2026:11:00:01 +0200] "GET /admin HTTP/1.1" 404 162 "-" "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000123)"
203.0.113.99 - - [14/Dec/2026:11:00:02 +0200] "GET /phpmyadmin/ HTTP/1.1" 404 162 "-" "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000123)"
203.0.113.99 - - [14/Dec/2026:11:00:03 +0200] "GET /.env?x=3 HTTP/1.1" 404 162 "-" "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000123)"
203.0.113.99 - - [14/Dec/2026:11:00:04 +0200] "GET /backup.zip HTTP/1.1" 404 162 "-" "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000123)"
203.0.113.99 - - [14/Dec/2026:11:00:05 +0200] "GET /server-status HTTP/1.1" 404 162 "-" "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000123)"
203.0.113.99 - - [14/Dec/2026:11:00:06 +0200] "GET /server-status?x=6 HTTP/1.1" 404 162 "-" "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000123)"
203.0.113.99 - - [14/Dec/2026:11:00:07 +0200] "GET /wp-login.php HTTP/1.1" 404 162 "-" "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000123)"
```
</details>

## 10. Direct SSH login as root

**Severity:** MEDIUM · **Source:** `10.0.4.12` (internal) · **Window:** 2026-12-14 12:20:00 → 2026-12-14 12:20:00 · **Events:** 1

**MITRE ATT&CK:** [T1078.003](https://attack.mitre.org/techniques/T1078/003/) Valid Accounts: Local Accounts

**Accounts:** `root`

**Verdict:** 🟠 Suspicious (medium confidence)

Direct root login over SSH. It may be legitimate admin work, but it's poor practice and hides who acted.

> ⚠️ Root login over SSH should normally be disabled (PermitRootLogin no).

> ⚠️ Source is an internal address: possible lateral movement or a compromised internal host.

**Actions**

- [ ] Confirm with the team who logged in.
- [ ] Set `PermitRootLogin no` and use named accounts with sudo.

**Verify next**

- Which internal host owns this IP, and who was using it at that time?
- Is this source IP a known admin/VPN address?

<details><summary>Evidence</summary>

```
Dec 14 12:20:00 web-01 sshd[62680]: Accepted password for root from 10.0.4.12 port 51515 ssh2
```
</details>
