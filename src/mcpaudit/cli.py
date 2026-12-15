"""`mcp-audit` — audit an MCP server over HTTP.

    mcp-audit http://localhost:8030/mcp                      # passive checks only
    mcp-audit http://localhost:8030/mcp --active --canary S  # + exploit probes (authorised targets only)
    mcp-audit --demo vulnerable --active                     # audit the bundled vulnerable server in-process
    mcp-audit URL --pin-file pins.json                       # detect definition changes across audits

Exit code 1 when any finding is at or above --fail-on (default: high), so it can gate CI.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from .checks import SEVERITY_ORDER, AuditConfig, Finding, run_audit
from .client import McpClient
from .servers.common import CANARY


def markdown(findings: list[Finding], meta: dict) -> str:
    counts = Counter(f.severity for f in findings)
    server = meta.get("server", {})
    lines = [f"# MCP audit: {server.get('name', '?')} {server.get('version', '')}", "",
             f"Protocol {meta.get('protocol')} · tools: {', '.join(meta['tools'])} · "
             f"mode: {'active' if meta['active'] else 'passive'}", "",
             "| Severity | Count |", "|---|---|"]
    lines += [f"| {s} | {counts.get(s, 0)} |" for s in reversed(SEVERITY_ORDER)]
    lines += ["", "| # | Severity | Finding | Tool | CWE | Evidence |", "|---|---|---|---|---|---|"]
    for i, f in enumerate(findings, 1):
        ev = f.evidence.replace("|", "\\|")
        lines.append(f"| {i} | **{f.severity}** | {f.title} (`{f.id}`) | `{f.tool or '-'}`"
                     f"{f' · `{f.param}`' if f.param else ''} | {f.cwe} | {ev} |")
    lines += ["", "## Remediation", ""]
    seen = set()
    for f in findings:
        if f.id not in seen:
            seen.add(f.id)
            lines.append(f"- **{f.id}**: {f.remediation}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="mcp-audit")
    ap.add_argument("url", nargs="?", help="MCP endpoint, e.g. http://localhost:8030/mcp")
    ap.add_argument("--demo", choices=["vulnerable", "hardened"], help="audit a bundled server in-process")
    ap.add_argument("--token", help="bearer token for the server")
    ap.add_argument("--active", action="store_true", help="run exploit probes (only against authorised targets)")
    ap.add_argument("--canary", action="append", default=[], help="string that must never appear in responses")
    ap.add_argument("--pin-file", help="JSON of tool-definition hashes; created on first run, compared after")
    ap.add_argument("--json", dest="json_out", help="write findings as JSON")
    ap.add_argument("--md", dest="md_out", help="write a Markdown report")
    ap.add_argument("--fail-on", default="high", choices=SEVERITY_ORDER)
    args = ap.parse_args(argv)
    if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    if args.demo:
        from .servers import hardened, vulnerable

        srv = (vulnerable if args.demo == "vulnerable" else hardened).build()
        client = McpClient(app=srv.app(), token=args.token or ("alice-token" if args.demo == "hardened" else None))
        args.canary.append(CANARY)
    elif args.url:
        client = McpClient(args.url, token=args.token)
    else:
        ap.error("give a URL or --demo")

    cfg = AuditConfig(active=args.active)
    cfg.canaries += args.canary
    pin_path = Path(args.pin_file) if args.pin_file else None
    if pin_path and pin_path.exists():
        cfg.pins = json.loads(pin_path.read_text(encoding="utf-8"))
    try:
        findings, meta = run_audit(client, cfg)
    except (ConnectionError, OSError) as exc:
        print(f"error: could not audit the server: {exc}", file=sys.stderr)
        return 2
    if pin_path and not pin_path.exists():
        pin_path.write_text(json.dumps(meta["pins"], indent=2), encoding="utf-8")

    report = markdown(findings, meta)
    print(report)
    if args.md_out:
        Path(args.md_out).write_text(report, encoding="utf-8")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps({"meta": meta, "findings": [f.to_dict() for f in findings]}, indent=2),
                                       encoding="utf-8")
    threshold = SEVERITY_ORDER.index(args.fail_on)
    return 1 if any(SEVERITY_ORDER.index(f.severity) >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
