"""Build the triage report (Markdown, HTML or JSON) from findings + verdicts."""

import html
import json
from collections import Counter
from datetime import datetime

from .detections import Finding

VERDICT_LABEL = {
    "likely_malicious": "🔴 Likely malicious",
    "suspicious": "🟠 Suspicious",
    "likely_benign": "🟢 Likely benign",
}


def build(findings: list[Finding], verdicts: list[dict], engine: str, stats: dict) -> dict:
    items = []
    for f, v in zip(findings, verdicts, strict=True):
        items.append({**f.to_dict(), "triage": v})
    sev = Counter(i["severity"] for i in items)
    return {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "engine": engine,
        "stats": stats,
        "summary": {
            "findings": len(items),
            "by_severity": dict(sev),
            "malicious_ips": sorted({i["ip"] for i in items if i["triage"]["verdict"] == "likely_malicious"}),
        },
        "findings": items,
    }


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False)


def to_markdown(r: dict) -> str:
    s = r["summary"]
    lines = [
        "# SOC log triage report",
        "",
        f"Generated {r['generated_at']} · triage engine: `{r['engine']}` · "
        f"{r['stats']['ssh_events']} SSH events, {r['stats']['web_events']} web requests analyzed",
        "",
        "## Summary",
        "",
        f"- **{s['findings']} findings**: " + ", ".join(f"{n} {k}" for k, n in sorted(s["by_severity"].items(), key=lambda x: ["critical", "high", "medium", "low"].index(x[0]))),
        f"- IPs to block: {', '.join(f'`{ip}`' for ip in s['malicious_ips']) or 'none'}",
        "",
        "| # | Severity | Finding | Source IP | MITRE ATT&CK | Verdict |",
        "|---|---|---|---|---|---|",
    ]
    for n, f in enumerate(r["findings"], 1):
        mitre = ", ".join(m["id"] for m in f["mitre"])
        lines.append(
            f"| {n} | {f['severity'].upper()} | {f['title']} | `{f['ip']}` | {mitre} | {VERDICT_LABEL.get(f['triage']['verdict'], f['triage']['verdict'])} |"
        )
    for n, f in enumerate(r["findings"], 1):
        t = f["triage"]
        lines += [
            "",
            f"## {n}. {f['title']}",
            "",
            f"**Severity:** {f['severity'].upper()} · **Source:** `{f['ip']}`{' (internal)' if f['internal_source'] else ''} · "
            f"**Window:** {f['first_seen'].replace('T', ' ')} → {f['last_seen'].replace('T', ' ')} · **Events:** {f['count']}",
            "",
            "**MITRE ATT&CK:** " + ", ".join(f"[{m['id']}](https://attack.mitre.org/techniques/{m['id'].replace('.', '/')}/) {m['name']}" for m in f["mitre"]),
        ]
        if f["users"]:
            lines.append(f"\n**Accounts:** {', '.join(f'`{u}`' for u in f['users'][:15])}")
        lines += [
            "",
            f"**Verdict:** {VERDICT_LABEL.get(t['verdict'], t['verdict'])} ({t.get('confidence', '?')} confidence)",
            "",
            t.get("reasoning", ""),
        ]
        for note in f["notes"]:
            lines.append(f"\n> ⚠️ {note}")
        if t.get("actions"):
            lines += ["", "**Actions**", ""] + [f"- [ ] {a}" for a in t["actions"]]
        if t.get("check"):
            lines += ["", "**Verify next**", ""] + [f"- {c}" for c in t["check"]]
        lines += ["", "<details><summary>Evidence</summary>", "", "```", *f["evidence"], "```", "</details>"]
    return "\n".join(lines) + "\n"


def to_html(r: dict) -> str:
    e = html.escape
    colors = {"critical": "#e5484d", "high": "#f76b15", "medium": "#ffc53d", "low": "#8b8d98"}
    cards = []
    for n, f in enumerate(r["findings"], 1):
        t = f["triage"]
        acts = "".join(f"<li>{e(a)}</li>" for a in t.get("actions", []))
        checks = "".join(f"<li>{e(c)}</li>" for c in t.get("check", []))
        notes = "".join(f"<p class=note>⚠️ {e(x)}</p>" for x in f["notes"])
        mitre = " ".join(f"<span class=tag>{e(m['id'])} {e(m['name'])}</span>" for m in f["mitre"])
        cards.append(f"""<article style="border-left-color:{colors[f['severity']]}">
<h2>{n}. {e(f['title'])}</h2>
<p><b>{e(f['severity'].upper())}</b> · <code>{e(f['ip'])}</code> · {e(f['first_seen'])} → {e(f['last_seen'])} · {f['count']} events</p>
<p>{mitre}</p>
<p><b>{e(VERDICT_LABEL.get(t['verdict'], t['verdict']))}</b>: {e(t.get('reasoning', ''))}</p>{notes}
<h3>Actions</h3><ul>{acts}</ul><h3>Verify next</h3><ul>{checks}</ul>
<details><summary>Evidence</summary><pre>{e(chr(10).join(f['evidence']))}</pre></details></article>""")
    s = r["summary"]
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>SOC triage report</title><style>
body{{font:15px system-ui;max-width:960px;margin:2rem auto;padding:0 1rem;background:#0f1115;color:#e6e6e6}}
article{{background:#171a21;border:1px solid #333;border-left:5px solid;border-radius:8px;padding:1rem 1.2rem;margin:1rem 0}}
.tag{{background:#262a33;border-radius:4px;padding:2px 6px;font-size:12px;margin-right:4px}}
.note{{background:#2a2410;padding:.4rem .6rem;border-radius:6px}} pre{{white-space:pre-wrap;font-size:12px;color:#aaa}}
h2{{margin:.2rem 0}} h3{{font-size:14px;margin:.8rem 0 .2rem}}
</style></head><body><h1>SOC log triage report</h1>
<p>{s['findings']} findings · engine <code>{e(r['engine'])}</code> · {r['stats']['ssh_events']} SSH events · {r['stats']['web_events']} web requests</p>
<p>IPs to block: {', '.join(f'<code>{e(ip)}</code>' for ip in s['malicious_ips']) or 'none'}</p>
{''.join(cards)}</body></html>"""
