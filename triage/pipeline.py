from . import llm, report
from .detections import detect
from .parsers import parse_access, parse_auth


def run(auth_lines, web_lines, fmt: str = "json", year: int | None = None) -> tuple[dict, str]:
    ssh = parse_auth(auth_lines, year)
    web = parse_access(web_lines)
    findings = detect(ssh + web)
    verdicts, engine = llm.triage([f.to_dict() for f in findings])
    rep = report.build(findings, verdicts, engine, {"ssh_events": len(ssh), "web_events": len(web)})
    render = {"json": report.to_json, "md": report.to_markdown, "html": report.to_html}[fmt]
    return rep, render(rep)
