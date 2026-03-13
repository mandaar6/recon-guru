"""
reconGuru Stage 8 — HTML Report Generation

Generates a single self-contained report.html with:
- Inline CSS and JS (no CDN dependencies)
- Dark theme, modern professional design
- Summary dashboard
- Per-subdomain cards with tech stack, headers, ports, CVEs, screenshots
- Color-coded findings (red/yellow/green)
"""

from __future__ import annotations

import asyncio
import base64
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src import logger


class ReportGen:
    """Stage 8: HTML report generation."""

    def __init__(self, config: dict[str, Any]):
        self.config = config

    async def run(
        self,
        targets: list[str],
        out_dir: Path,
        version: str = "1.0.0",
        subdomains: list[str] | None = None,
        live_data: dict | None = None,
        tech_data: dict | None = None,
        ports_data: dict | None = None,
        exploits_data: dict | None = None,
        shodan_data: dict | None = None,
        **kwargs,
    ) -> None:
        domain = targets[0] if targets else "unknown"
        subdomains = subdomains or []
        live_data = live_data or {}
        tech_data = tech_data or {}
        ports_data = ports_data or {}
        exploits_data = exploits_data or {}
        shodan_data = shodan_data or {}

        loop = asyncio.get_event_loop()
        html = await loop.run_in_executor(
            None,
            lambda: self._build_html(
                domain=domain,
                version=version,
                out_dir=out_dir,
                subdomains=subdomains,
                live_data=live_data,
                tech_data=tech_data,
                ports_data=ports_data,
                exploits_data=exploits_data,
                shodan_data=shodan_data,
            ),
        )

        report_path = out_dir / "report.html"
        report_path.write_text(html, encoding="utf-8")
        logger.success(f"HTML report generated: {report_path}")

    def _build_html(
        self,
        domain: str,
        version: str,
        out_dir: Path,
        subdomains: list[str],
        live_data: dict,
        tech_data: dict,
        ports_data: dict,
        exploits_data: dict,
        shodan_data: dict,
    ) -> str:
        """Build the complete self-contained HTML string."""

        live_results = live_data.get("results", {})
        live_2xx = live_results.get("2xx", [])
        total_found = len(subdomains)
        live_count = len(live_2xx)

        # Count totals
        total_ports = sum(
            len(d.get("open_ports", []))
            for d in ports_data.values()
        )
        total_cves = sum(
            len(e.get("cves", []))
            for e in exploits_data.values()
        )
        total_exploits = sum(
            len(e.get("exploits", []))
            for e in exploits_data.values()
        )

        scan_ts = live_data.get("meta", {}).get(
            "scanned_at", datetime.now(timezone.utc).isoformat()
        )

        # Build per-subdomain cards HTML
        cards_html = ""
        all_subs = sorted(set(list(live_2xx) + list(tech_data.keys()) + list(ports_data.keys())))
        if not all_subs:
            all_subs = subdomains[:20]  # fallback if nothing live

        for sub in all_subs:
            cards_html += self._build_subdomain_card(
                subdomain=sub,
                live_results=live_results,
                tech_data=tech_data.get(sub, {}),
                ports_info=ports_data.get(sub, {}),
                shodan_info=shodan_data.get(sub, {}),
                screenshots_dir=out_dir / "screenshots",
            )

        # Build all-subdomains table
        all_subs_rows = ""
        for sub in sorted(subdomains):
            status = "—"
            status_class = ""
            for bucket, bucket_subs in live_results.items():
                if sub in bucket_subs:
                    status = bucket
                    if bucket == "2xx":
                        status_class = "status-live"
                    elif bucket in ("4xx", "5xx"):
                        status_class = "status-dead"
                    else:
                        status_class = "status-redir"
                    break
            all_subs_rows += f'<tr><td>{sub}</td><td class="{status_class}">{status}</td></tr>\n'

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>reconGuru Report — {domain}</title>
<style>
{self._css()}
</style>
</head>
<body>
<div class="header">
  <div class="header-inner">
    <div class="logo">
      <span class="logo-rg">recon</span><span class="logo-guru">Guru</span>
      <span class="version">v{version}</span>
    </div>
    <div class="header-info">
      <div class="domain-badge">{domain}</div>
      <div class="scan-time">Scanned: {scan_ts}</div>
    </div>
  </div>
</div>

<div class="container">

  <!-- SUMMARY DASHBOARD -->
  <section class="section">
    <h2 class="section-title">Summary Dashboard</h2>
    <div class="stats-grid">
      <div class="stat-card">
        <div class="stat-number">{total_found}</div>
        <div class="stat-label">Subdomains Found</div>
      </div>
      <div class="stat-card stat-live">
        <div class="stat-number">{live_count}</div>
        <div class="stat-label">Live (2xx)</div>
      </div>
      <div class="stat-card stat-ports">
        <div class="stat-number">{total_ports}</div>
        <div class="stat-label">Open Ports</div>
      </div>
      <div class="stat-card stat-cve">
        <div class="stat-number">{total_cves}</div>
        <div class="stat-label">CVEs Found</div>
      </div>
      <div class="stat-card stat-exploit">
        <div class="stat-number">{total_exploits}</div>
        <div class="stat-label">Exploits Found</div>
      </div>
    </div>

    <!-- Subdomain status breakdown -->
    <div class="breakdown-grid">
      <div class="breakdown-item">
        <span class="breakdown-label">2xx Live</span>
        <span class="breakdown-count live">{len(live_results.get("2xx", []))}</span>
      </div>
      <div class="breakdown-item">
        <span class="breakdown-label">3xx Redirect</span>
        <span class="breakdown-count redir">{len(live_results.get("3xx", []))}</span>
      </div>
      <div class="breakdown-item">
        <span class="breakdown-label">4xx Error</span>
        <span class="breakdown-count dead">{len(live_results.get("4xx", []))}</span>
      </div>
      <div class="breakdown-item">
        <span class="breakdown-label">5xx Server Error</span>
        <span class="breakdown-count dead">{len(live_results.get("5xx", []))}</span>
      </div>
      <div class="breakdown-item">
        <span class="breakdown-label">Timeout</span>
        <span class="breakdown-count neutral">{len(live_results.get("timeout", []))}</span>
      </div>
    </div>
  </section>

  <!-- ALL SUBDOMAINS TABLE -->
  <section class="section">
    <h2 class="section-title">All Discovered Subdomains
      <span class="count-badge">{len(subdomains)}</span>
    </h2>
    <div class="table-wrapper">
      <table class="data-table">
        <thead><tr><th>Subdomain</th><th>Status</th></tr></thead>
        <tbody>
          {all_subs_rows if all_subs_rows else '<tr><td colspan="2" style="text-align:center">No subdomains discovered</td></tr>'}
        </tbody>
      </table>
    </div>
  </section>

  <!-- PER-SUBDOMAIN CARDS -->
  <section class="section">
    <h2 class="section-title">Subdomain Analysis
      <span class="count-badge">{len(all_subs)}</span>
    </h2>
    <div id="cards-search">
      <input type="text" id="card-filter" class="search-input" 
             placeholder="Filter subdomains..." oninput="filterCards(this.value)"/>
    </div>
    <div id="subdomain-cards">
      {cards_html if cards_html else '<div class="empty-state">No live subdomains to display.</div>'}
    </div>
  </section>

</div>

<footer class="footer">
  <div>reconGuru v{version} — For authorized security testing only</div>
  <div>Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</div>
</footer>

<script>
{self._js()}
</script>
</body>
</html>"""

    def _build_subdomain_card(
        self,
        subdomain: str,
        live_results: dict,
        tech_data: dict,
        ports_info: dict,
        shodan_info: dict,
        screenshots_dir: Path,
    ) -> str:
        """Build the HTML card for a single subdomain."""

        # Status
        status_code = "—"
        status_class = "card-neutral"
        for bucket, subs in live_results.items():
            if subdomain in subs:
                status_code = bucket
                if bucket == "2xx":
                    status_class = "card-live"
                elif bucket in ("4xx", "5xx"):
                    status_class = "card-error"
                else:
                    status_class = "card-redir"
                break

        ip = ports_info.get("ip", shodan_info.get("ip", ""))
        technologies = tech_data.get("technologies", [])
        headers = tech_data.get("headers", {})
        missing_headers = tech_data.get("missing_headers", [])
        findings = tech_data.get("findings", [])
        open_ports = ports_info.get("open_ports", [])

        # Screenshot
        screenshot_html = self._get_screenshot_html(subdomain, screenshots_dir)

        # Tech badges
        tech_badges = "".join(
            f'<span class="tech-badge">{t}</span>' for t in technologies[:10]
        )

        # Headers table
        headers_rows = ""
        for h, val in headers.items():
            if val is None:
                if h in missing_headers:
                    row_class = "header-missing"
                    val_display = '<span class="missing-label">⚠ MISSING</span>'
                else:
                    row_class = ""
                    val_display = "<em>not present</em>"
            else:
                row_class = "header-present"
                val_display = f'<code class="header-val">{self._esc(str(val)[:120])}</code>'
            headers_rows += (
                f'<tr class="{row_class}">'
                f'<td class="header-name">{h}</td>'
                f'<td>{val_display}</td>'
                f"</tr>"
            )

        # Ports table
        ports_rows = ""
        for port_entry in open_ports:
            port_num = port_entry.get("port", "")
            proto = port_entry.get("protocol", "tcp")
            service = port_entry.get("service", "")
            version_str = port_entry.get("version", "")
            cves = port_entry.get("cves", [])
            exploits = port_entry.get("exploits", [])

            row_class = ""
            if cves or exploits:
                row_class = "port-vulnerable"

            cve_html = ""
            for cve_id in cves:
                cve_html += f'<span class="cve-badge">{self._esc(cve_id)}</span>'

            exploit_html = ""
            for exp in exploits:
                exploit_html += f'<div class="exploit-entry">💥 {self._esc(str(exp)[:80])}</div>'

            ports_rows += f"""
<tr class="{row_class}">
  <td><strong>{port_num}</strong>/{proto}</td>
  <td>{self._esc(service)}</td>
  <td><code>{self._esc(version_str)}</code></td>
  <td>{cve_html if cve_html else '<span class="clean">✓ clean</span>'}</td>
  <td>{exploit_html if exploit_html else '—'}</td>
</tr>"""

        # Findings summary
        findings_html = ""
        if findings:
            findings_html = '<div class="findings-list">'
            for f in findings:
                sev = f.get("severity", "info")
                sev_class = "finding-medium" if sev == "medium" else "finding-info"
                findings_html += (
                    f'<span class="{sev_class}">'
                    f'⚠ {f.get("type", "")}: {f.get("header", f.get("message", ""))}'
                    f"</span>"
                )
            findings_html += "</div>"

        has_cves = any(p.get("cves") for p in open_ports)
        card_severity = "card-critical" if has_cves else status_class

        return f"""
<div class="subdomain-card {card_severity}" data-sub="{subdomain}">
  <div class="card-header" onclick="toggleCard(this)">
    <div class="card-title">
      <span class="status-dot {status_class}"></span>
      <span class="subdomain-name">{subdomain}</span>
      {f'<span class="ip-badge">{ip}</span>' if ip else ''}
      {f'<span class="port-count">{len(open_ports)} port(s)</span>' if open_ports else ''}
      {f'<span class="cve-count">⚠ {sum(len(p.get("cves",[])) for p in open_ports)} CVE(s)</span>' if has_cves else ''}
    </div>
    <div class="card-toggle">▼</div>
  </div>
  <div class="card-body" style="display:none">
    <div class="card-grid">

      <div class="card-col">
        <!-- Screenshot -->
        {screenshot_html}

        <!-- Tech Stack -->
        <div class="card-section">
          <h4>Technologies</h4>
          <div class="tech-badges">
            {tech_badges if tech_badges else '<em class="muted">None detected</em>'}
          </div>
        </div>

        <!-- Findings -->
        {f'<div class="card-section findings-section"><h4>Findings</h4>{findings_html}</div>' if findings else ''}
      </div>

      <div class="card-col">
        <!-- Response Headers -->
        <div class="card-section">
          <h4>Response Headers</h4>
          {f'<div class="missing-summary">⚠ {len(missing_headers)} missing security header(s)</div>' if missing_headers else ''}
          <table class="headers-table">
            <tbody>{headers_rows}</tbody>
          </table>
        </div>
      </div>

    </div>

    <!-- Ports Table -->
    {f'''
    <div class="card-section ports-section">
      <h4>Open Ports & Services</h4>
      <table class="ports-table">
        <thead>
          <tr>
            <th>Port</th><th>Service</th><th>Version</th>
            <th>CVEs</th><th>Exploits</th>
          </tr>
        </thead>
        <tbody>{ports_rows}</tbody>
      </table>
    </div>
    ''' if open_ports else '<div class="muted card-section">No open ports detected</div>'}

  </div>
</div>"""

    def _get_screenshot_html(self, subdomain: str, screenshots_dir: Path) -> str:
        """Find and base64-encode a screenshot for a subdomain."""
        # Try various naming conventions gowitness may produce
        candidates = [
            screenshots_dir / f"https-{subdomain}.png",
            screenshots_dir / f"http-{subdomain}.png",
            screenshots_dir / f"https_{subdomain}.png",
            screenshots_dir / f"http_{subdomain}.png",
        ]
        # Also glob for anything matching the subdomain name
        if screenshots_dir.exists():
            for png in screenshots_dir.glob("*.png"):
                if subdomain.replace(".", "-") in png.stem or subdomain in png.stem:
                    candidates.insert(0, png)
                    break

        for candidate in candidates:
            if candidate.exists():
                try:
                    b64 = base64.b64encode(candidate.read_bytes()).decode()
                    return f'''
<div class="card-section screenshot-section">
  <h4>Screenshot</h4>
  <img class="screenshot-img" src="data:image/png;base64,{b64}"
       alt="Screenshot of {subdomain}" loading="lazy"/>
</div>'''
                except Exception:
                    pass
        return ""

    # ------------------------------------------------------------------
    # CSS and JS
    # ------------------------------------------------------------------

    def _css(self) -> str:
        return """
:root {
  --bg: #0d0d14;
  --bg2: #13131e;
  --bg3: #1a1a2e;
  --border: #252540;
  --accent: #7c6af7;
  --accent2: #5af7c6;
  --green: #2adc7a;
  --yellow: #f7c35a;
  --red: #f75a5a;
  --blue: #5aa8f7;
  --text: #e8e8f0;
  --muted: #6c6c8a;
  --card-radius: 12px;
  --transition: 0.2s ease;
}
* { margin: 0; padding: 0; box-sizing: border-box; }
body {
  font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.6;
}
.header {
  background: linear-gradient(135deg, #1a0a3e 0%, #0d0d14 50%, #0a2e1a 100%);
  border-bottom: 1px solid var(--border);
  padding: 20px 0;
  position: sticky;
  top: 0;
  z-index: 100;
  backdrop-filter: blur(10px);
}
.header-inner {
  max-width: 1400px;
  margin: 0 auto;
  padding: 0 24px;
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.logo {
  display: flex;
  align-items: baseline;
  gap: 4px;
}
.logo-rg {
  font-size: 1.8rem;
  font-weight: 800;
  color: var(--accent);
  letter-spacing: -1px;
}
.logo-guru {
  font-size: 1.8rem;
  font-weight: 800;
  color: var(--accent2);
  letter-spacing: -1px;
}
.version {
  font-size: 0.75rem;
  color: var(--muted);
  margin-left: 8px;
  font-weight: 400;
}
.header-info { text-align: right; }
.domain-badge {
  font-size: 1.1rem;
  font-weight: 700;
  color: var(--text);
  background: rgba(124,106,247,0.15);
  border: 1px solid rgba(124,106,247,0.3);
  padding: 4px 12px;
  border-radius: 6px;
  display: inline-block;
}
.scan-time { font-size: 0.8rem; color: var(--muted); margin-top: 4px; }
.container {
  max-width: 1400px;
  margin: 0 auto;
  padding: 32px 24px;
}
.section { margin-bottom: 40px; }
.section-title {
  font-size: 1.25rem;
  font-weight: 700;
  color: var(--text);
  margin-bottom: 20px;
  padding-bottom: 10px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  gap: 10px;
}
.count-badge {
  font-size: 0.75rem;
  background: var(--bg3);
  border: 1px solid var(--border);
  color: var(--muted);
  padding: 2px 8px;
  border-radius: 20px;
  font-weight: 500;
}

/* Stats */
.stats-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 16px;
  margin-bottom: 20px;
}
.stat-card {
  background: var(--bg2);
  border: 1px solid var(--border);
  border-radius: var(--card-radius);
  padding: 20px;
  text-align: center;
  transition: transform var(--transition), box-shadow var(--transition);
}
.stat-card:hover {
  transform: translateY(-2px);
  box-shadow: 0 8px 30px rgba(0,0,0,0.3);
}
.stat-number {
  font-size: 2.5rem;
  font-weight: 800;
  line-height: 1;
  margin-bottom: 6px;
  background: linear-gradient(135deg, var(--accent), var(--accent2));
  -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;
  background-clip: text;
}
.stat-live .stat-number { background: linear-gradient(135deg, var(--green), var(--accent2)); -webkit-background-clip: text; background-clip: text; }
.stat-cve .stat-number { background: linear-gradient(135deg, var(--red), #f7a05a); -webkit-background-clip: text; background-clip: text; }
.stat-exploit .stat-number { background: linear-gradient(135deg, #f7a05a, var(--red)); -webkit-background-clip: text; background-clip: text; }
.stat-ports .stat-number { background: linear-gradient(135deg, var(--blue), var(--accent)); -webkit-background-clip: text; background-clip: text; }
.stat-label { font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
.breakdown-grid {
  display: flex;
  gap: 12px;
  flex-wrap: wrap;
}
.breakdown-item {
  background: var(--bg3);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 16px;
  display: flex;
  align-items: center;
  gap: 10px;
}
.breakdown-label { font-size: 0.85rem; color: var(--muted); }
.breakdown-count {
  font-size: 1.1rem;
  font-weight: 700;
  padding: 2px 8px;
  border-radius: 4px;
}
.breakdown-count.live { color: var(--green); background: rgba(42,220,122,0.1); }
.breakdown-count.redir { color: var(--yellow); background: rgba(247,195,90,0.1); }
.breakdown-count.dead { color: var(--red); background: rgba(247,90,90,0.1); }
.breakdown-count.neutral { color: var(--muted); background: var(--bg); }

/* Table */
.table-wrapper {
  border-radius: var(--card-radius);
  border: 1px solid var(--border);
  overflow: hidden;
  max-height: 400px;
  overflow-y: auto;
}
.data-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.875rem;
}
.data-table thead {
  background: var(--bg3);
  position: sticky;
  top: 0;
}
.data-table th {
  padding: 12px 16px;
  text-align: left;
  font-size: 0.75rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
  border-bottom: 1px solid var(--border);
}
.data-table td {
  padding: 10px 16px;
  border-bottom: 1px solid rgba(37,37,64,0.5);
}
.data-table tbody tr:hover { background: rgba(124,106,247,0.05); }
.status-live { color: var(--green); font-weight: 600; }
.status-redir { color: var(--yellow); }
.status-dead { color: var(--red); }

/* Search */
.search-input {
  width: 100%;
  max-width: 400px;
  background: var(--bg2);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 16px;
  color: var(--text);
  font-size: 0.9rem;
  margin-bottom: 20px;
  transition: border-color var(--transition);
}
.search-input:focus {
  outline: none;
  border-color: var(--accent);
}
.search-input::placeholder { color: var(--muted); }

/* Subdomain Cards */
.subdomain-card {
  background: var(--bg2);
  border: 1px solid var(--border);
  border-radius: var(--card-radius);
  margin-bottom: 12px;
  overflow: hidden;
  transition: border-color var(--transition);
}
.subdomain-card.card-live { border-left: 3px solid var(--green); }
.subdomain-card.card-critical { border-left: 3px solid var(--red); }
.subdomain-card.card-error { border-left: 3px solid var(--red); }
.subdomain-card.card-redir { border-left: 3px solid var(--yellow); }
.subdomain-card.card-neutral { border-left: 3px solid var(--muted); }
.card-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 16px 20px;
  cursor: pointer;
  user-select: none;
  transition: background var(--transition);
}
.card-header:hover { background: rgba(124,106,247,0.06); }
.card-title {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.status-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
}
.status-dot.card-live { background: var(--green); box-shadow: 0 0 6px var(--green); }
.status-dot.card-critical, .status-dot.card-error { background: var(--red); box-shadow: 0 0 6px var(--red); }
.status-dot.card-redir { background: var(--yellow); }
.status-dot.card-neutral { background: var(--muted); }
.subdomain-name {
  font-weight: 600;
  font-size: 0.95rem;
  font-family: 'Courier New', monospace;
}
.ip-badge {
  font-size: 0.75rem;
  background: var(--bg3);
  border: 1px solid var(--border);
  padding: 2px 8px;
  border-radius: 4px;
  color: var(--muted);
}
.port-count {
  font-size: 0.75rem;
  color: var(--blue);
  background: rgba(90,168,247,0.1);
  padding: 2px 8px;
  border-radius: 4px;
}
.cve-count {
  font-size: 0.75rem;
  color: var(--red);
  background: rgba(247,90,90,0.1);
  padding: 2px 8px;
  border-radius: 4px;
  font-weight: 700;
}
.card-toggle {
  color: var(--muted);
  font-size: 0.8rem;
  transition: transform var(--transition);
  flex-shrink: 0;
}
.card-toggle.open { transform: rotate(180deg); }

.card-body { padding: 20px; border-top: 1px solid var(--border); }
.card-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 20px;
  margin-bottom: 20px;
}
@media (max-width: 768px) { .card-grid { grid-template-columns: 1fr; } }
.card-section { margin-bottom: 20px; }
.card-section h4 {
  font-size: 0.75rem;
  text-transform: uppercase;
  letter-spacing: 0.07em;
  color: var(--muted);
  margin-bottom: 10px;
}

/* Tech badges */
.tech-badges { display: flex; flex-wrap: wrap; gap: 6px; }
.tech-badge {
  font-size: 0.75rem;
  background: rgba(124,106,247,0.12);
  border: 1px solid rgba(124,106,247,0.25);
  color: var(--accent);
  padding: 3px 10px;
  border-radius: 20px;
}

/* Headers table */
.headers-table { width: 100%; border-collapse: collapse; font-size: 0.8rem; }
.headers-table td { padding: 6px 8px; border-bottom: 1px solid rgba(37,37,64,0.5); vertical-align: top; }
.header-name { color: var(--muted); white-space: nowrap; width: 40%; }
.header-val { font-size: 0.75rem; word-break: break-all; }
.header-missing td { background: rgba(247,195,90,0.05); }
.header-missing .header-name { color: var(--yellow); }
.missing-label { color: var(--yellow); font-weight: 600; font-size: 0.75rem; }
.header-present td { }
.missing-summary {
  font-size: 0.8rem;
  color: var(--yellow);
  background: rgba(247,195,90,0.08);
  border: 1px solid rgba(247,195,90,0.2);
  border-radius: 6px;
  padding: 6px 10px;
  margin-bottom: 8px;
}

/* Ports table */
.ports-section { }
.ports-table { width: 100%; border-collapse: collapse; font-size: 0.8rem; }
.ports-table th {
  padding: 8px 12px;
  text-align: left;
  font-size: 0.7rem;
  text-transform: uppercase;
  color: var(--muted);
  border-bottom: 1px solid var(--border);
  background: var(--bg3);
}
.ports-table td { padding: 8px 12px; border-bottom: 1px solid rgba(37,37,64,0.5); }
.ports-table tr.port-vulnerable td { background: rgba(247,90,90,0.05); }
.cve-badge {
  display: inline-block;
  font-size: 0.7rem;
  background: rgba(247,90,90,0.15);
  border: 1px solid rgba(247,90,90,0.3);
  color: var(--red);
  padding: 2px 6px;
  border-radius: 4px;
  margin: 1px;
  font-family: monospace;
}
.exploit-entry { font-size: 0.75rem; color: #f7a05a; margin: 2px 0; }
.clean { color: var(--green); font-size: 0.75rem; }

/* Findings */
.findings-section { }
.findings-list { display: flex; flex-direction: column; gap: 6px; }
.finding-medium {
  display: block;
  font-size: 0.8rem;
  color: var(--yellow);
  background: rgba(247,195,90,0.08);
  border-left: 3px solid var(--yellow);
  padding: 6px 10px;
  border-radius: 0 6px 6px 0;
}
.finding-info {
  display: block;
  font-size: 0.8rem;
  color: var(--blue);
  background: rgba(90,168,247,0.08);
  border-left: 3px solid var(--blue);
  padding: 6px 10px;
  border-radius: 0 6px 6px 0;
}

/* Screenshots */
.screenshot-section { }
.screenshot-img {
  width: 100%;
  max-width: 450px;
  border-radius: 8px;
  border: 1px solid var(--border);
  display: block;
}

.muted { color: var(--muted); font-size: 0.85rem; }
.empty-state {
  text-align: center;
  padding: 60px 20px;
  color: var(--muted);
  font-size: 1rem;
}

/* Footer */
.footer {
  text-align: center;
  padding: 24px;
  border-top: 1px solid var(--border);
  color: var(--muted);
  font-size: 0.8rem;
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
}

/* Scrollbar */
::-webkit-scrollbar { width: 6px; height: 6px; }
::-webkit-scrollbar-track { background: var(--bg); }
::-webkit-scrollbar-thumb { background: var(--border); border-radius: 3px; }
::-webkit-scrollbar-thumb:hover { background: var(--accent); }
code { font-family: 'Courier New', monospace; }
"""

    def _js(self) -> str:
        return """
function toggleCard(headerElem) {
  var card = headerElem.closest('.subdomain-card');
  var body = card.querySelector('.card-body');
  var toggle = headerElem.querySelector('.card-toggle');
  if (body.style.display === 'none' || body.style.display === '') {
    body.style.display = 'block';
    toggle.classList.add('open');
  } else {
    body.style.display = 'none';
    toggle.classList.remove('open');
  }
}

function filterCards(query) {
  var cards = document.querySelectorAll('.subdomain-card');
  var q = query.toLowerCase().trim();
  cards.forEach(function(card) {
    var sub = card.getAttribute('data-sub') || '';
    card.style.display = (!q || sub.includes(q)) ? 'block' : 'none';
  });
}

// Auto-expand cards with CVEs
document.addEventListener('DOMContentLoaded', function() {
  document.querySelectorAll('.subdomain-card.card-critical').forEach(function(card) {
    var body = card.querySelector('.card-body');
    var toggle = card.querySelector('.card-toggle');
    if (body) body.style.display = 'block';
    if (toggle) toggle.classList.add('open');
  });
});
"""

    @staticmethod
    def _esc(s: str) -> str:
        """HTML-escape a string."""
        return (
            s.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#39;")
        )
