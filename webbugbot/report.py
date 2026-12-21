"""Report rendering."""
from __future__ import annotations
import html, json
from collections import Counter
from pathlib import Path
from .models import Finding, RANK
from confidence import cluster

def write_json(findings: list[Finding], target: str, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"target": target, "count": len(findings),
               "by_severity": dict(Counter(f.severity for f in findings)),
               "findings": [f.to_dict() for f in findings]}
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path

def console(findings: list[Finding], verbose: bool = False) -> str:
    try:
        findings = cluster(findings)  # collapse same host/path/family
    except Exception:
        pass
    if not findings:
        return ("no findings on the tested surface."
                if not getattr(findings, "_total", 0)
                else "no findings at the requested severity threshold.")
    counts = Counter(f.severity for f in findings)
    summary = "  ".join(f"{k}:{counts[k]}" for k in sorted(counts, key=lambda s: RANK.get(s, 9)))
    lines = [f"total {len(findings)}   {summary}", ""]
    for f in findings:
        lines.append(f"[{f.severity.upper():8}] #{f.class_id:<3} {f.name}")
        lines.append(f"           {f.url}")
        lines.append(f"           {f.evidence}")
        if verbose and f.remediation:
            lines.append(f"           fix: {f.remediation}")
        lines.append("")
    return "\n".join(lines).rstrip()

_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>webbugbot - {target}</title>
<style>
:root{{--bg:#0e1116;--fg:#d7dde5;--dim:#8b96a5;--line:#232a33;--crit:#ff5d5d;--high:#ff9f43;--med:#f7d154;--low:#6fb3ff;--info:#8b96a5}}
body{{background:var(--bg);color:var(--fg);font:14px/1.55 ui-monospace,Menlo,Consolas,monospace;margin:0;padding:32px}}
h1{{font-size:18px;font-weight:600;letter-spacing:.18em;text-transform:uppercase;border-bottom:1px solid var(--line);padding-bottom:14px}}
table{{width:100%;border-collapse:collapse;margin-top:24px}}
th,td{{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{color:var(--dim);font-weight:500;text-transform:uppercase;font-size:11px;letter-spacing:.12em}}
.critical{{color:var(--crit)}}.high{{color:var(--high)}}.medium{{color:var(--med)}}.low{{color:var(--low)}}.info{{color:var(--info)}}
code{{color:var(--dim)}}
</style></head><body>
<h1>webbugbot report</h1>
<p><code>{target}</code> &middot; {count} findings</p>
<table><thead><tr><th>sev</th><th>id</th><th>class</th><th>url</th><th>evidence</th></tr></thead><tbody>
{rows}
</tbody></table></body></html>"""

def write_html(findings: list[Finding], target: str, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = "\n".join(
        "<tr>"
        f"<td class='{f.severity}'>{f.severity}</td><td>{f.class_id}</td>"
        f"<td>{html.escape(f.name)}</td><td><code>{html.escape(f.url)}</code></td>"
        f"<td>{html.escape(f.evidence)}</td></tr>"
        for f in findings)
    path.write_text(_HTML.format(target=html.escape(target), count=len(findings), rows=rows), encoding="utf-8")
    return path
