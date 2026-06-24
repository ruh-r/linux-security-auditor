import os
import html
from typing import Dict, Any, List


SEVERITY_COLOR = {
    "critical": "#e05a7a",
    "warning":  "#d4846a",
    "info":     "#a087c9",
    "pass":     "#7aba9b",
}

SEVERITY_BADGE = {
    "critical": "badge-critical",
    "warning":  "badge-warning",
    "info":     "badge-info",
    "pass":     "badge-pass",
}


class HTMLReporter:
    def __init__(self, output_dir: str = "reports"):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

    def write(self, data: Dict[str, Any], filename: str = "report.html") -> str:
        path = os.path.join(self.output_dir, filename)
        with open(path, "w", encoding="utf-8") as f:
            f.write(self._render(data))
        return path

    def _render(self, data: Dict[str, Any]) -> str:
        meta = data.get("meta", {})
        summary = data.get("summary", {})
        findings = data.get("findings", [])

        # Group findings by category (derived from check_id prefix)
        categories: Dict[str, List[dict]] = {}
        for f in findings:
            prefix = f["check_id"].split("-")[0]
            categories.setdefault(prefix, []).append(f)

        category_names = {
            "SSH":  "SSH Configuration",
            "SUID": "SUID/SGID Files",
            "PWD":  "Password Policy",
            "SVC":  "Services & Open Ports",
            "CRN":  "Cron Jobs",
            "LOG":  "Logging & Auditing",
            "SYS":  "System",
        }

        findings_html = ""
        for prefix, items in categories.items():
            cat_name = category_names.get(prefix, prefix)
            cat_critical = sum(1 for i in items if i["severity"] == "critical" and not i["passed"])
            cat_warning = sum(1 for i in items if i["severity"] == "warning" and not i["passed"])
            cat_passed = sum(1 for i in items if i["passed"])
            findings_html += f"""
            <div class="category-section">
                <div class="category-header">
                    <h2>{html.escape(cat_name)}</h2>
                    <div class="cat-stats">
                        <span class="badge badge-critical">{cat_critical} Critical</span>
                        <span class="badge badge-warning">{cat_warning} Warning</span>
                        <span class="badge badge-pass">{cat_passed} Pass</span>
                    </div>
                </div>
                <div class="findings-list">
            """
            for f in items:
                sev = f["severity"] if not f["passed"] else "pass"
                badge_class = SEVERITY_BADGE.get(sev, "badge-info")
                color = SEVERITY_COLOR.get(sev, "#6b7280")
                detail_html = ""
                if f.get("detail"):
                    escaped = html.escape(f["detail"])
                    detail_html = f'<pre class="detail-block">{escaped}</pre>'
                rec_html = ""
                if f.get("recommendation"):
                    rec_html = f'<p class="recommendation"><strong>Recommendation:</strong> {html.escape(f["recommendation"])}</p>'
                cis_html = ""
                if f.get("cis_reference"):
                    cis_html = f'<span class="cis-ref">{html.escape(f["cis_reference"])}</span>'

                findings_html += f"""
                <div class="finding-card" style="border-left: 4px solid {color}">
                    <div class="finding-header">
                        <span class="check-id">{html.escape(f['check_id'])}</span>
                        <span class="badge {badge_class}">{sev.upper()}</span>
                        {cis_html}
                    </div>
                    <h3 class="finding-title">{html.escape(f['title'])}</h3>
                    <p class="finding-desc">{html.escape(f['description'])}</p>
                    {rec_html}
                    {detail_html}
                </div>
                """
            findings_html += "</div></div>"

        # Summary donut chart data
        total_flagged = summary.get("critical", 0) + summary.get("warning", 0) + summary.get("info", 0)
        pct_pass = round(summary.get("passed", 0) / max(summary.get("total", 1), 1) * 100)

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Linux Security Audit Report — {html.escape(meta.get('hostname', 'Unknown'))}</title>
<style>
  :root {{
    --critical: #e05a7a;
    --warning:  #d4846a;
    --info:     #a087c9;
    --pass:     #7aba9b;
    --bg:       #fff5f7;
    --surface:  #ffffff;
    --surface2: #fff0f3;
    --text:     #3d2a30;
    --text-muted: #9e7a84;
    --border:   #f0d0d8;
    --font: 'Segoe UI', system-ui, -apple-system, sans-serif;
    --mono: 'Cascadia Code', 'Fira Code', 'Consolas', monospace;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: var(--font); line-height: 1.6; }}

  /* Header */
  .header {{
    background: linear-gradient(135deg, #fce4ec 0%, #ffd6e0 100%);
    border-bottom: 1px solid var(--border);
    padding: 2rem 3rem;
  }}
  .header-inner {{ max-width: 1200px; margin: 0 auto; }}
  .header h1 {{ font-size: 1.75rem; font-weight: 700; color: #7a3045; }}
  .header h1 span {{ color: #e05a7a; }}
  .header-meta {{ margin-top: 0.5rem; color: var(--text-muted); font-size: 0.85rem; }}
  .header-meta span {{ margin-right: 1.5rem; }}

  /* Summary cards */
  .summary-bar {{
    background: #fff8f9;
    border-bottom: 1px solid var(--border);
    padding: 1.5rem 3rem;
  }}
  .summary-inner {{
    max-width: 1200px;
    margin: 0 auto;
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: 1rem;
  }}
  .summary-card {{
    background: var(--surface);
    border-radius: 12px;
    padding: 1rem 1.25rem;
    border: 1px solid var(--border);
    text-align: center;
    box-shadow: 0 1px 4px rgba(220,130,150,0.08);
  }}
  .summary-card .count {{ font-size: 2rem; font-weight: 700; }}
  .summary-card .label {{ font-size: 0.75rem; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.05em; }}
  .summary-card.critical .count {{ color: var(--critical); }}
  .summary-card.warning  .count {{ color: var(--warning); }}
  .summary-card.info     .count {{ color: var(--info); }}
  .summary-card.pass     .count {{ color: var(--pass); }}
  .summary-card.total    .count {{ color: #7a3045; }}

  /* Progress bar */
  .progress-section {{
    max-width: 1200px;
    margin: 1rem auto 0;
    padding: 0 3rem;
  }}
  .progress-bar {{ background: #fad7e0; border-radius: 4px; height: 8px; overflow: hidden; margin-top: 0.25rem; }}
  .progress-fill {{ height: 100%; background: linear-gradient(90deg, #f9a8be, #7aba9b); border-radius: 4px; transition: width 0.5s; }}
  .progress-label {{ font-size: 0.8rem; color: var(--text-muted); }}

  /* Content */
  .content {{ max-width: 1200px; margin: 2rem auto; padding: 0 3rem 4rem; }}

  /* Category sections */
  .category-section {{ margin-bottom: 2.5rem; }}
  .category-header {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0.75rem 1rem;
    background: linear-gradient(90deg, #fce4ec, #fff0f3);
    border: 1px solid var(--border);
    border-radius: 10px 10px 0 0;
  }}
  .category-header h2 {{ font-size: 1rem; font-weight: 600; color: #7a3045; }}
  .cat-stats {{ display: flex; gap: 0.5rem; }}
  .findings-list {{ border: 1px solid var(--border); border-top: none; border-radius: 0 0 10px 10px; overflow: hidden; }}

  /* Finding cards */
  .finding-card {{
    background: var(--surface);
    padding: 1rem 1.25rem;
    border-bottom: 1px solid var(--border);
  }}
  .finding-card:last-child {{ border-bottom: none; }}
  .finding-header {{ display: flex; align-items: center; gap: 0.5rem; margin-bottom: 0.4rem; }}
  .check-id {{ font-family: var(--mono); font-size: 0.75rem; color: var(--text-muted); background: #fce4ec; padding: 0.1rem 0.4rem; border-radius: 3px; }}
  .cis-ref {{ font-size: 0.72rem; color: #c9a0ac; margin-left: auto; }}
  .finding-title {{ font-size: 0.95rem; font-weight: 600; color: #5a2535; margin-bottom: 0.3rem; }}
  .finding-desc {{ font-size: 0.875rem; color: var(--text-muted); margin-bottom: 0.4rem; }}
  .recommendation {{ font-size: 0.85rem; color: #7a9e6a; margin-bottom: 0.4rem; }}
  .detail-block {{
    background: #fff5f7;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.6rem 0.8rem;
    font-family: var(--mono);
    font-size: 0.775rem;
    color: #6b4050;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 200px;
    overflow-y: auto;
    margin-top: 0.4rem;
  }}

  /* Badges */
  .badge {{
    display: inline-block;
    padding: 0.15rem 0.55rem;
    border-radius: 999px;
    font-size: 0.7rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }}
  .badge-critical {{ background: #fde8ee; color: #c0435f; border: 1px solid #f5b8c8; }}
  .badge-warning  {{ background: #fdeee8; color: #b86040; border: 1px solid #f5cdb8; }}
  .badge-info     {{ background: #f0eaf8; color: #7055a8; border: 1px solid #d5c8ee; }}
  .badge-pass     {{ background: #e8f5ee; color: #437a5a; border: 1px solid #b8dfc8; }}

  /* Footer */
  .footer {{ text-align: center; padding: 2rem; color: var(--text-muted); font-size: 0.8rem; border-top: 1px solid var(--border); background: #fff8f9; }}

  @media (max-width: 768px) {{
    .summary-inner {{ grid-template-columns: repeat(2, 1fr); }}
    .header, .summary-bar, .content {{ padding-left: 1rem; padding-right: 1rem; }}
    .progress-section {{ padding: 0 1rem; }}
  }}
</style>
</head>
<body>

<header class="header">
  <div class="header-inner">
    <h1>🛡 Linux Security <span>Audit Report</span></h1>
    <div class="header-meta">
      <span>🖥 {html.escape(meta.get('hostname', 'Unknown'))}</span>
      <span>💻 {html.escape(meta.get('platform', 'Unknown'))}</span>
      <span>🕐 {html.escape(meta.get('timestamp', ''))}</span>
      <span>v{html.escape(meta.get('auditor_version', '1.0.0'))}</span>
    </div>
  </div>
</header>

<div class="summary-bar">
  <div class="summary-inner">
    <div class="summary-card total">
      <div class="count">{summary.get('total', 0)}</div>
      <div class="label">Total Checks</div>
    </div>
    <div class="summary-card critical">
      <div class="count">{summary.get('critical', 0)}</div>
      <div class="label">Critical</div>
    </div>
    <div class="summary-card warning">
      <div class="count">{summary.get('warning', 0)}</div>
      <div class="label">Warning</div>
    </div>
    <div class="summary-card info">
      <div class="count">{summary.get('info', 0)}</div>
      <div class="label">Info</div>
    </div>
    <div class="summary-card pass">
      <div class="count">{summary.get('passed', 0)}</div>
      <div class="label">Passed</div>
    </div>
  </div>
</div>

<div class="progress-section summary-bar" style="background:transparent; border:none; padding-top:0.5rem; padding-bottom:1rem;">
  <div class="progress-label">Pass rate: {pct_pass}%</div>
  <div class="progress-bar"><div class="progress-fill" style="width:{pct_pass}%"></div></div>
</div>

<main class="content">
{findings_html}
</main>

<footer class="footer">
  Generated by <strong>linux-security-auditor</strong> | Based on CIS Benchmark for Linux |
  <a href="https://github.com/ruh-r/linux-security-auditor" style="color:#e05a7a">GitHub</a>
</footer>

</body>
</html>"""
