"""
reporter.py — HTML & JSON Report Generator

Produces a dark-mode HTML report (similar to gqlscan) and a JSON findings file.
"""

import json
import os
from datetime import datetime


SEVERITY_COLORS = {
    "CRITICAL": "#ff4d4d",
    "HIGH":     "#ff8c42",
    "MEDIUM":   "#f5c842",
    "LOW":      "#4da6ff",
    "INFO":     "#7ec8a0",
}

SEVERITY_BG = {
    "CRITICAL": "rgba(255,77,77,0.12)",
    "HIGH":     "rgba(255,140,66,0.12)",
    "MEDIUM":   "rgba(245,200,66,0.10)",
    "LOW":      "rgba(77,166,255,0.10)",
    "INFO":     "rgba(126,200,160,0.08)",
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


class Reporter:
    def __init__(self, target: dict, findings: list, elapsed: float):
        self.target   = target
        self.findings = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.get("severity", "INFO"), 99))
        self.elapsed  = elapsed
        self.ts       = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

    # ------------------------------------------------------------------ #
    # JSON                                                                 #
    # ------------------------------------------------------------------ #

    def json(self, path: str):
        os.makedirs(os.path.dirname(path) if os.path.dirname(path) else ".", exist_ok=True)
        output = {
            "meta": {
                "tool":      "BGP Vulnerability Scanner",
                "version":   "1.0.0",
                "timestamp": self.ts,
                "elapsed_s": self.elapsed,
                "target":    self.target,
            },
            "summary":  self._summary_counts(),
            "findings": self.findings,
        }
        with open(path, "w") as f:
            json.dump(output, f, indent=2)

    # ------------------------------------------------------------------ #
    # HTML                                                                 #
    # ------------------------------------------------------------------ #

    def html(self, path: str):
        os.makedirs(os.path.dirname(path) if os.path.dirname(path) else ".", exist_ok=True)
        counts = self._summary_counts()
        target_label = (
            self.target.get("domain") or
            self.target.get("ip") or
            self.target.get("prefix") or
            f"AS{self.target.get('asn')}" or
            "Unknown"
        )

        finding_blocks = "\n".join(self._render_finding(f, i) for i, f in enumerate(self.findings))
        summary_badges = "\n".join(
            f'<div class="badge sev-{sev.lower()}">'
            f'<span class="count">{counts.get(sev, 0)}</span>'
            f'<span class="label">{sev}</span></div>'
            for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        )

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>BGP Scan — {target_label}</title>
<style>
  :root {{
    --bg:       #0d1117;
    --bg2:      #161b22;
    --bg3:      #21262d;
    --border:   #30363d;
    --text:     #e6edf3;
    --muted:    #8b949e;
    --accent:   #58a6ff;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; font-size: 14px; line-height: 1.6; }}
  .container {{ max-width: 1100px; margin: 0 auto; padding: 2rem 1.5rem; }}

  /* Header */
  .header {{ border-bottom: 1px solid var(--border); padding-bottom: 1.5rem; margin-bottom: 2rem; }}
  .header h1 {{ font-size: 22px; font-weight: 600; color: var(--accent); }}
  .header .meta {{ color: var(--muted); font-size: 13px; margin-top: 6px; display: flex; gap: 2rem; flex-wrap: wrap; }}
  .header .meta span b {{ color: var(--text); }}

  /* Summary badges */
  .summary {{ display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 2rem; }}
  .badge {{ border-radius: 8px; padding: 12px 20px; min-width: 90px; text-align: center; border: 1px solid transparent; }}
  .badge .count {{ display: block; font-size: 26px; font-weight: 700; line-height: 1; }}
  .badge .label {{ display: block; font-size: 11px; font-weight: 500; margin-top: 4px; letter-spacing: .05em; opacity: .85; }}
  .badge.sev-critical {{ background: rgba(255,77,77,.12);  border-color: rgba(255,77,77,.3);  color: #ff4d4d; }}
  .badge.sev-high     {{ background: rgba(255,140,66,.12); border-color: rgba(255,140,66,.3); color: #ff8c42; }}
  .badge.sev-medium   {{ background: rgba(245,200,66,.10); border-color: rgba(245,200,66,.3); color: #f5c842; }}
  .badge.sev-low      {{ background: rgba(77,166,255,.10); border-color: rgba(77,166,255,.3); color: #4da6ff; }}
  .badge.sev-info     {{ background: rgba(126,200,160,.08);border-color: rgba(126,200,160,.3);color: #7ec8a0; }}

  /* Target info */
  .target-card {{ background: var(--bg2); border: 1px solid var(--border); border-radius: 10px; padding: 1.2rem 1.5rem; margin-bottom: 2rem; }}
  .target-card h2 {{ font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); margin-bottom: 12px; }}
  .target-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(200px, 1fr)); gap: 10px; }}
  .kv {{ display: flex; flex-direction: column; }}
  .kv .k {{ font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .06em; }}
  .kv .v {{ font-size: 14px; font-weight: 500; color: var(--text); font-family: monospace; }}

  /* Findings */
  .findings-header {{ font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); margin-bottom: 1rem; }}
  .finding {{ background: var(--bg2); border: 1px solid var(--border); border-radius: 10px; margin-bottom: 12px; overflow: hidden; }}
  .finding-head {{ display: flex; align-items: flex-start; gap: 14px; padding: 1rem 1.25rem; cursor: pointer; }}
  .finding-head:hover {{ background: var(--bg3); }}
  .sev-pill {{ font-size: 11px; font-weight: 700; padding: 3px 10px; border-radius: 5px; white-space: nowrap; margin-top: 2px; }}
  .finding-title {{ font-size: 14px; font-weight: 500; flex: 1; }}
  .finding-module {{ font-size: 11px; color: var(--muted); margin-top: 3px; font-family: monospace; }}
  .finding-body {{ display: none; padding: 0 1.25rem 1.25rem; border-top: 1px solid var(--border); }}
  .finding-body.open {{ display: block; }}
  .finding-body section {{ margin-top: 1rem; }}
  .finding-body h4 {{ font-size: 11px; text-transform: uppercase; letter-spacing: .07em; color: var(--muted); margin-bottom: 6px; }}
  .finding-body p {{ color: var(--text); font-size: 13px; line-height: 1.7; }}
  .finding-body pre {{ background: var(--bg3); border: 1px solid var(--border); border-radius: 6px; padding: 12px; font-size: 12px; overflow-x: auto; color: var(--text); white-space: pre-wrap; word-break: break-all; }}

  .footer {{ margin-top: 3rem; padding-top: 1.5rem; border-top: 1px solid var(--border); color: var(--muted); font-size: 12px; text-align: center; }}
</style>
</head>
<body>
<div class="container">

  <div class="header">
    <h1>BGP Vulnerability Scanner</h1>
    <div class="meta">
      <span><b>Target:</b> {target_label}</span>
      <span><b>ASN:</b> AS{self.target.get('asn', '—')} ({self.target.get('as_name', '')})</span>
      <span><b>Prefix:</b> {self.target.get('prefix', '—')}</span>
      <span><b>Scanned:</b> {self.ts}</span>
      <span><b>Duration:</b> {self.elapsed}s</span>
    </div>
  </div>

  <div class="summary">{summary_badges}</div>

  <div class="target-card">
    <h2>Target Details</h2>
    <div class="target-grid">
      {self._kv('Domain',  self.target.get('domain', '—'))}
      {self._kv('IP',      self.target.get('ip', '—'))}
      {self._kv('Prefix',  self.target.get('prefix', '—'))}
      {self._kv('ASN',     f"AS{self.target.get('asn', '—')}")}
      {self._kv('AS Name', self.target.get('as_name', '—'))}
      {self._kv('Country', self.target.get('country', '—'))}
      {self._kv('RIR',     self.target.get('rir', '—'))}
    </div>
  </div>

  <div class="findings-header">{len(self.findings)} finding(s)</div>
  {finding_blocks}

  <div class="footer">BGP Vulnerability Scanner v1.0 — SwiftSafe Security Research</div>
</div>

<script>
  document.querySelectorAll('.finding-head').forEach(h => {{
    h.addEventListener('click', () => {{
      h.nextElementSibling.classList.toggle('open');
    }});
  }});
</script>
</body>
</html>"""

        with open(path, "w") as f:
            f.write(html)

    # ------------------------------------------------------------------ #
    # Helpers                                                              #
    # ------------------------------------------------------------------ #

    def _summary_counts(self) -> dict:
        counts = {}
        for f in self.findings:
            s = f.get("severity", "INFO")
            counts[s] = counts.get(s, 0) + 1
        return counts

    def _kv(self, key: str, value: str) -> str:
        return f'<div class="kv"><span class="k">{key}</span><span class="v">{value}</span></div>'

    def _render_finding(self, f: dict, idx: int) -> str:
        sev       = f.get("severity", "INFO")
        color     = SEVERITY_COLORS.get(sev, "#8b949e")
        evidence  = json.dumps(f.get("evidence", {}), indent=2)
        return f"""
<div class="finding">
  <div class="finding-head">
    <span class="sev-pill" style="background:{SEVERITY_BG.get(sev,'')};color:{color};border:1px solid {color}40">{sev}</span>
    <div>
      <div class="finding-title">{f.get('title', '')}</div>
      <div class="finding-module">module: {f.get('module', '')} &nbsp;|&nbsp; prefix: {f.get('prefix', '—')} &nbsp;|&nbsp; asn: {f.get('asn', '—')}</div>
    </div>
  </div>
  <div class="finding-body">
    <section>
      <h4>Description</h4>
      <p>{f.get('description', '')}</p>
    </section>
    {"" if not f.get('remediation') else f'<section><h4>Remediation</h4><p>{f["remediation"]}</p></section>'}
    <section>
      <h4>Evidence</h4>
      <pre>{evidence}</pre>
    </section>
  </div>
</div>"""