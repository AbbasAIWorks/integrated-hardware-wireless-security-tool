"""Self-contained HTML report (no external resources)."""
from __future__ import annotations

from datetime import datetime
from html import escape
from pathlib import Path

from core.config import REPORT_DIR
from core.models import kind_label

SEV_COLORS = {"Critical": "#7f1d1d", "High": "#c2410c", "Medium": "#b45309",
              "Low": "#1d4ed8", "Informational": "#475569"}

CSS = """
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f1f5f9;color:#0f172a}
.wrap{max-width:960px;margin:0 auto;padding:24px}
h1{margin:0 0 4px}h2{border-bottom:2px solid #cbd5e1;padding-bottom:4px;margin-top:32px}
.card{background:#fff;border-radius:8px;padding:16px;margin:12px 0;box-shadow:0 1px 3px #0002}
.badge{display:inline-block;color:#fff;border-radius:4px;padding:2px 8px;font-size:12px;font-weight:600}
.origin{background:#e2e8f0;color:#334155;border-radius:4px;padding:2px 8px;font-size:12px;margin-left:6px}
.sim{background:#ede9fe;color:#5b21b6}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #cbd5e1;padding:6px 8px;text-align:left;font-size:14px}
th{background:#e2e8f0}pre{background:#0f172a;color:#e2e8f0;padding:8px;border-radius:4px;white-space:pre-wrap;word-break:break-all;font-size:12px}
.note{background:#fef9c3;border-left:4px solid #ca8a04;padding:8px 12px;font-size:13px}
"""


def _badge(sev: str) -> str:
    return (f'<span class="badge" style="background:'
            f'{SEV_COLORS.get(sev, "#475569")}">{escape(sev)}</span>')


def render_html(data: dict) -> str:
    p, s = data["project"], data["summary"]
    rows = "".join(
        f"<tr><td>{escape(m['module'])}</td><td>{escape(str(m['target']))}"
        f"</td><td>{m['checks_performed']}</td></tr>"
        for m in data["modules_tested"])
    counts = "".join(
        f"<td>{_badge(k)}<br>{v}</td>"
        for k, v in s["severity_counts"].items())
    top = (f" (highest: {escape(s['highest_indicator_severity'])})"
           if s.get("highest_indicator_severity") else "")
    finds = []
    for f in data["findings"]:
        sim = " sim" if f["origin"] == "Simulated result" else ""
        vuln = escape(kind_label(f.get("kind"), f.get("is_vulnerability")))
        ev = (f"<b>Evidence</b><pre>{escape(f['evidence'])}</pre>"
              if f["evidence"] else "")
        rec = (f"<p><b>Recommendation:</b> {escape(f['recommendation'])}</p>"
               if f["recommendation"] else "")
        finds.append(
            f'<div class="card">{_badge(f["severity"])}'
            f'<span class="origin{sim}">{escape(f["origin"])}</span>'
            f'<span class="origin">{vuln}</span>'
            f'<h3 style="margin:8px 0">{escape(f["title"])}</h3>'
            f'<small>{escape(f["module"])}</small>'
            f'<p>{escape(f["description"])}</p>{ev}{rec}</div>')
    recs = "".join(f"<li>{escape(r)}</li>" for r in data["recommendations"]) \
        or "<li>No corrective actions required.</li>"
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Security Assessment Report</title><style>{CSS}</style></head><body>
<div class="wrap"><h1>Security Assessment Report</h1>
<div>{escape(p['title'])} v{escape(p['version'])}</div>
<div class="card"><table>
<tr><th>Project</th><td>{escape(p['title'])}</td></tr>
<tr><th>Subject</th><td>{escape(p['subject'])}</td></tr>
<tr><th>Assessment date</th><td>{escape(data['assessment_date'])}</td></tr>
<tr><th>Assessor</th><td>{escape(data.get('assessor') or '-')}</td></tr>
<tr><th>Overall rating*</th><td>{_badge(s['overall_rating'])}</td></tr></table>
<p style="font-size:12px">*Based on confirmed vulnerabilities from real and
file-based results only. Indicators, observations, simulated and
inconclusive results do not affect it.</p></div>
<h2>Overall summary</h2><div class="card"><p>{escape(s['summary_text'])}</p>
<table><tr>{counts}</tr></table>
<table>
<tr><th>Confirmed vulnerabilities</th><td>{s['confirmed_count']}</td></tr>
<tr><th>Indicators needing review</th><td>{s['indicator_count']}{top}</td></tr>
<tr><th>Observations</th><td>{s['observation_count']}</td></tr>
<tr><th>Simulated results</th><td>{s['simulated_count']}</td></tr></table>
<p>Total checks performed:
{s['total_checks']}</p></div>
<h2>Modules tested</h2><div class="card"><table>
<tr><th>Module</th><th>Target</th><th>Checks</th></tr>{rows}</table></div>
<h2>Findings ({s['total_findings']})</h2>{''.join(finds)}
<h2>Recommended fixes</h2><div class="card"><ol>{recs}</ol></div>
<h2>Notes and limitations</h2><div class="note">{escape(data['disclaimer'])}
</div><p style="font-size:12px;color:#64748b">Generated locally on
{datetime.now().strftime('%Y-%m-%d %H:%M')}. For educational use on
systems and files you are authorised to analyse.</p></div></body></html>"""


def write_html_report(data: dict, path: str | Path | None = None) -> Path:
    path = Path(path) if path else REPORT_DIR / (
        "report_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".html")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(data), encoding="utf-8")
    return path
