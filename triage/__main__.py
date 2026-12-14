"""CLI: python -m triage --auth auth.log --web access.log --format md -o report.md"""

import argparse
import sys

from .pipeline import run


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="triage", description="Detect and triage attacks in SSH and web server logs.")
    p.add_argument("--auth", action="append", default=[], help="SSH auth log (syslog), repeatable")
    p.add_argument("--web", action="append", default=[], help="nginx/Apache combined access log, repeatable")
    p.add_argument("--year", type=int, help="year for syslog timestamps (they have none); default: current")
    p.add_argument("--format", choices=["md", "html", "json"], default="md")
    p.add_argument("-o", "--output", help="write here instead of stdout")
    p.add_argument("--fail-on", choices=["critical", "high", "medium"], help="exit 2 if a finding is this severe or worse (for CI/cron)")
    args = p.parse_args(argv)
    if not args.auth and not args.web:
        p.error("give at least one --auth or --web log")

    def read(paths):
        lines = []
        for path in paths:
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines += fh.readlines()
        return lines

    report, text = run(read(args.auth), read(args.web), fmt=args.format, year=args.year)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        s = report["summary"]
        print(f"{s['findings']} findings {s['by_severity']} -> {args.output}", file=sys.stderr)
    else:
        print(text)

    if args.fail_on:
        order = ["critical", "high", "medium"]
        worst = order[: order.index(args.fail_on) + 1]
        if any(f["severity"] in worst for f in report["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
