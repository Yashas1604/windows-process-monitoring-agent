"""
STEP 6: Reporting
--------------------
Exports the final detection results as structured JSON, CSV, and a
self-contained HTML report for easy review/sharing.
"""

import csv
import json
import os
from datetime import datetime


def export_json(alerts, out_dir, filename="detection_report.json"):
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, filename)
    with open(path, "w") as f:
        json.dump(alerts, f, indent=2)
    return path


def export_csv(alerts, out_dir, filename="detection_report.csv"):
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, filename)
    fields = ["timestamp", "category", "severity", "target", "message"]
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for a in alerts:
            writer.writerow(a)
    return path


def export_html(alerts, out_dir, filename="detection_report.html", scan_meta=None):
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, filename)

    severity_colors = {
        "critical": "#b91c1c",
        "high": "#c2410c",
        "medium": "#a16207",
        "low": "#4b5563",
    }

    rows = ""
    for a in alerts:
        color = severity_colors.get(a["severity"], "#4b5563")
        rows += f"""
        <tr>
            <td>{a['timestamp']}</td>
            <td>{a['category']}</td>
            <td><span style="color:{color};font-weight:600;text-transform:uppercase;
                 font-size:12px;">{a['severity']}</span></td>
            <td>{a['target']}</td>
            <td>{a['message']}</td>
        </tr>"""

    meta = scan_meta or {}
    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Windows Service &amp; Process Monitoring Agent - Detection Report</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Arial, sans-serif; background:#f8fafc;
          color:#1e293b; margin:0; padding:32px; }}
  h1 {{ font-size:22px; margin-bottom:4px; }}
  .meta {{ color:#64748b; font-size:13px; margin-bottom:24px; }}
  table {{ width:100%; border-collapse:collapse; background:#fff; box-shadow:0 1px 3px
           rgba(0,0,0,0.08); border-radius:8px; overflow:hidden; }}
  th {{ background:#1e293b; color:#fff; text-align:left; padding:10px 14px; font-size:13px; }}
  td {{ padding:10px 14px; border-bottom:1px solid #e2e8f0; font-size:13px; }}
  tr:last-child td {{ border-bottom:none; }}
  .summary {{ display:flex; gap:16px; margin-bottom:24px; }}
  .card {{ background:#fff; border-radius:8px; padding:14px 20px; box-shadow:0 1px 3px
           rgba(0,0,0,0.08); }}
  .card .num {{ font-size:22px; font-weight:700; }}
  .card .lbl {{ font-size:12px; color:#64748b; }}
</style>
</head>
<body>
  <h1>Windows Service &amp; Process Monitoring Agent</h1>
  <div class="meta">Generated {datetime.now().isoformat()}
    | Processes scanned: {meta.get('process_count', 'N/A')}
    | Services scanned: {meta.get('service_count', 'N/A')}
  </div>
  <div class="summary">
    <div class="card"><div class="num">{len(alerts)}</div><div class="lbl">Total Alerts</div></div>
    <div class="card"><div class="num">{sum(1 for a in alerts if a['severity']=='critical')}</div><div class="lbl">Critical</div></div>
    <div class="card"><div class="num">{sum(1 for a in alerts if a['severity']=='high')}</div><div class="lbl">High</div></div>
    <div class="card"><div class="num">{sum(1 for a in alerts if a['severity']=='low')}</div><div class="lbl">Low</div></div>
  </div>
  <table>
    <tr><th>Timestamp</th><th>Category</th><th>Severity</th><th>Target</th><th>Message</th></tr>
    {rows if rows else '<tr><td colspan="5">No alerts — system clean.</td></tr>'}
  </table>
</body>
</html>"""

    with open(path, "w") as f:
        f.write(html)
    return path
