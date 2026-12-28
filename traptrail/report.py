import hashlib
import html
import json
from datetime import datetime, timezone
from pathlib import Path

def save_reports(incident: dict, sample_path: str, out_dir: str = "reports") -> tuple[Path, Path]:
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    stem = Path(sample_path).stem
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = Path(out_dir) / f"{stem}_{ts}.json"
    html_path = Path(out_dir) / f"{stem}_{ts}.html"

    json_text = json.dumps(incident, indent=2, default=str)
    json_path.write_text(json_text, encoding="utf-8")
    digest = hashlib.sha256(json_text.encode("utf-8")).hexdigest()

    v = incident["verdict"]
    sev = v["severity"]
    ctx = incident["context"]
    agent = incident.get("agent")
    badge_color = {"LOW": "#b45309", "MEDIUM": "#c2410c", "HIGH": "#b91c1c", "CRITICAL": "#7f1d1d"}.get(sev, "#334155")

    ev_items = "".join(f"<li>{html.escape(e)}</li>" for e in v["evidence"])
    gap_items = "".join(f"<li>{html.escape(g)}</li>" for g in v["could_not_determine"])
    pb_items = "".join(f"<li>{html.escape(s)}</li>" for s in incident["playbook"])
    tl_text_items = "".join(f"<li>{html.escape(line)}</li>" for line in incident.get("timeline", [])[:25])
    tl_rows = "".join(
        f"<tr><td>{html.escape(str(e['time']))}</td><td>{e['event_id']}</td>"
        f"<td>{html.escape(str(e.get('source', '')))}</td>"
        f"<td>{html.escape(str(e.get('result', '')))}</td></tr>"
        for e in incident["events"][:25]
    )

    agent_html = ""
    if agent:
        findings = "".join(
            f"<li>{html.escape(f['text'])} <code>{f.get('event_ids', [])}</code>"
            f"{' <b>[unverified]</b>' if f.get('unverified') else ''}</li>"
            for f in agent.get("findings", [])
        )
        actions = "".join(
            f"<li><b>{html.escape(a['action'])}</b>: {html.escape(a.get('reason', ''))}</li>"
            for a in agent.get("proposed_actions", [])
        )
        agent_html = f"""
        <section>
          <h2>Agent Triage (Model: {html.escape(str(agent.get('model_used')))})</h2>
          <p><b>Summary:</b> {html.escape(str(agent.get('summary', '')))}</p>
          <p><b>Rule Floor:</b> {agent.get('rule_floor')} | <b>Final Severity:</b> {agent.get('severity')} |
             <b>Actions Executed:</b> {agent.get('actions_executed')}</p>
          <h3>Findings</h3><ul>{findings}</ul>
          <h3>Proposed Actions (Human Approval Required)</h3><ul>{actions}</ul>
        </section>"""

    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>TrapTrail Report - {html.escape(stem)}</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 24px; color: #0f172a; background: #f8fafc; }}
  .card {{ max-width: 920px; margin: auto; background: #fff; padding: 24px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,.08); }}
  .badge {{ display: inline-block; padding: 4px 12px; border-radius: 999px; color: #fff; background: {badge_color}; font-weight: 700; }}
  h1 {{ margin-top: 0; }} h2 {{ border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid #e2e8f0; }}
  code {{ background: #f1f5f9; padding: 1px 4px; border-radius: 4px; }}
</style></head><body><div class="card">
  <h1>TrapTrail Incident Report <span class="badge">{sev}</span></h1>
  <p><b>Sample:</b> {html.escape(sample_path)} | <b>MITRE ATT&amp;CK:</b> {', '.join(v['mitre'])}<br>
     <b>Noise Filter:</b> {ctx['total_in_window']} in window, {ctx['kept_count']} kept, {ctx['dropped_count']} dropped<br>
     <b>Evidence SHA-256:</b> <code>{digest}</code></p>
  <section><h2>Verdict</h2><p>{html.escape(v['summary'])}</p></section>
  <section><h2>Key Evidence</h2><ul>{ev_items}</ul></section>
  <section><h2>Plain-Language Timeline</h2><ul>{tl_text_items}</ul></section>
  <section><h2>Raw Events (First 25 Related Events)</h2>
    <table><tr><th>Time (UTC)</th><th>Event ID</th><th>Source</th><th>Result</th></tr>{tl_rows}</table>
  </section>
  <section><h2>Could Not Determine</h2><ul>{gap_items}</ul></section>
  <section><h2>Response Playbook</h2><ol>{pb_items}</ol></section>
  {agent_html}
</div></body></html>"""
    html_path.write_text(page, encoding="utf-8")
    return html_path, json_path