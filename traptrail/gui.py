"""Minimal local web GUI for TrapTrail (stdlib http.server, zero extra dependencies)."""
import json
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from traptrail.bundle import create_evidence_bundle
from traptrail.context import collect_context
from traptrail.decoy import check_bait_integrity, check_decoy
from traptrail.detector import detect
from traptrail.forwarder import forward_alerts
from traptrail.playbook import build_playbook
from traptrail.report import write_reports
from traptrail.timeline import build_timeline
from traptrail.verdict import make_verdict

HTML_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>TrapTrail — Minimal SOC Dashboard</title>
<style>
  :root { --bg:#0f172a; --card:#1e293b; --border:#334155; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); padding:24px; }
  .wrap { max-width:980px; margin:0 auto; }
  h1 { margin:0 0 4px; font-size:1.5rem; }
  .sub { color:var(--muted); margin:0 0 20px; font-size:.9rem; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; margin-bottom:16px; }
  .row { display:flex; gap:12px; flex-wrap:wrap; align-items:center; }
  select, button, input[type=checkbox] { font-size:.9rem; }
  select, button { background:#0f172a; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:8px 12px; }
  button { cursor:pointer; background:#0284c7; border-color:#0284c7; font-weight:600; }
  button.sec { background:transparent; border-color:var(--border); font-weight:500; }
  button:hover { opacity:.9; }
  .badge { display:inline-block; padding:3px 10px; border-radius:999px; font-weight:700; font-size:.8rem; }
  .CRITICAL { background:#991b1b; color:#fecaca; }
  .HIGH { background:#9a3412; color:#fed7aa; }
  .MEDIUM { background:#854d0e; color:#fef08a; }
  .LOW { background:#1e40af; color:#bfdbfe; }
  .NONE { background:#166534; color:#bbf7d0; }
  pre { background:#0b1120; border:1px solid var(--border); border-radius:6px; padding:12px; overflow:auto; font-size:.82rem; white-space:pre-wrap; }
  a { color:var(--accent); }
  .kv { display:grid; grid-template-columns:150px 1fr; gap:6px 12px; font-size:.9rem; }
  .k { color:var(--muted); }
</style>
</head>
<body>
<div class="wrap">
  <h1>TrapTrail</h1>
  <p class="sub">Minimal SOC Dashboard &mdash; Deterministic Honeytoken Detection &amp; Triage</p>

  <div class="card">
    <div class="row" style="justify-content:space-between;">
      <strong>Decoy &amp; Bait-File Integrity</strong>
      <div class="row">
        <button class="sec" onclick="checkStatus()">Refresh Status</button>
        <button class="sec" onclick="sendForward()">Forward alerts.jsonl</button>
      </div>
    </div>
    <div id="statusBox" style="margin-top:10px;font-size:.88rem;color:var(--muted);">Loading...</div>
  </div>

  <div class="card">
    <strong>Analyze Sample Events</strong>
    <div class="row" style="margin-top:10px;">
      <select id="sampleSel"></select>
      <select id="agentMode">
        <option value="rules">Rules-only (no LLM)</option>
        <option value="offline">Agent: offline (Ollama)</option>
        <option value="light">Agent: light (Gemini waterfall)</option>
        <option value="advanced">Agent: advanced (Gemini waterfall)</option>
      </select>
      <label class="row" style="gap:6px;font-size:.88rem;">
        <input type="checkbox" id="bundleChk" checked /> Create .bundle.zip
      </label>
      <button onclick="runAnalyze()">Run Analysis</button>
    </div>
  </div>

  <div class="card" id="resultCard" style="display:none;">
    <div class="row" style="justify-content:space-between;margin-bottom:10px;">
      <strong>Incident Report</strong>
      <span id="sevBadge" class="badge NONE">NONE</span>
    </div>
    <div id="resultKv" class="kv"></div>
    <div id="links" style="margin-top:12px;font-size:.88rem;"></div>
    <pre id="timelineBox" style="margin-top:12px;"></pre>
  </div>
</div>

<script>
async function loadSamples() {
  const r = await fetch('/api/samples');
  const list = await r.json();
  const sel = document.getElementById('sampleSel');
  sel.innerHTML = list.map(s => `<option value="${s}">${s}</option>`).join('');
}
async function checkStatus() {
  const r = await fetch('/api/status');
  const d = await r.json();
  document.getElementById('statusBox').innerHTML =
    `<div><strong>Decoy (${d.decoy.account}):</strong> ${d.decoy.status}</div>` +
    `<div><strong>Bait file (${d.bait.path}):</strong> ${d.bait.status}</div>`;
}
async function runAnalyze() {
  const sample = document.getElementById('sampleSel').value;
  const mode = document.getElementById('agentMode').value;
  const bundle = document.getElementById('bundleChk').checked;
  const res = await fetch('/api/analyze', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ sample, mode, bundle })
  });
  const d = await res.json();
  document.getElementById('resultCard').style.display = 'block';
  const badge = document.getElementById('sevBadge');
  badge.className = 'badge ' + (d.severity || 'NONE');
  badge.textContent = d.severity || 'NONE';

  if (d.silent) {
    document.getElementById('resultKv').innerHTML =
      `<div class="k">Result</div><div>No decoy alerts triggered (silent / false-positive clean).</div>`;
    document.getElementById('links').innerHTML = '';
    document.getElementById('timelineBox').textContent = '';
    return;
  }
  document.getElementById('resultKv').innerHTML =
    `<div class="k">Verdict</div><div>${d.verdict}</div>` +
    `<div class="k">MITRE ATT&amp;CK</div><div>${(d.mitre || []).join(', ') || '—'}</div>` +
    `<div class="k">Evidence</div><div>${(d.evidence || []).join('; ') || '—'}</div>` +
    `<div class="k">Gaps</div><div>${(d.gaps || []).join('; ') || '—'}</div>` +
    `<div class="k">Next step</div><div>${d.next_step || '—'}</div>` +
    (d.agent_note ? `<div class="k">Agent</div><div>${d.agent_note}</div>` : '');

  let lnk = '';
  if (d.html_report) lnk += `<a href="/reports/${d.html_name}" target="_blank">Open HTML Report</a>`;
  if (d.bundle_name) lnk += ` &nbsp;|&nbsp; <a href="/reports/${d.bundle_name}" target="_blank">Download .bundle.zip</a>`;
  document.getElementById('links').innerHTML = lnk;
  document.getElementById('timelineBox').textContent = (d.timeline || []).join('\n');
}
async function sendForward() {
  const r = await fetch('/api/forward', { method: 'POST' });
  const d = await r.json();
  alert(d.message);
}
loadSamples();
checkStatus();
</script>
</body>
</html>
"""


class _TrapTrailGUIHandler(BaseHTTPRequestHandler):
    def _send_json(self, obj, code=200):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/":
            raw = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif parsed.path == "/api/samples":
            samples = sorted(p.name for p in Path("samples").glob("*.json"))
            self._send_json(samples)
        elif parsed.path == "/api/status":
            self._send_json({
                "decoy": check_decoy(),
                "bait": check_bait_integrity(),
            })
        elif parsed.path.startswith("/reports/"):
            fname = Path(parsed.path.replace("/reports/", "")).name
            fpath = Path("reports") / fname
            if not fpath.exists():
                self.send_error(404)
                return
            ctype = "application/zip" if fname.endswith(".zip") else "text/html; charset=utf-8"
            raw = fpath.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        else:
            self.send_error(404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")

        if self.path == "/api/analyze":
            sample_name = Path(body.get("sample", "s4.json")).name
            sample_path = Path("samples") / sample_name
            events = json.loads(sample_path.read_text(encoding="utf-8"))
            hits = detect(events)
            if not hits:
                self._send_json({"silent": True, "severity": "NONE"})
                return

            ctx = collect_context(events, hits)
            verdict = make_verdict(hits, ctx)
            timeline = build_timeline(events, hits, verdict)
            playbook = build_playbook(verdict)

            agent_rep = None
            agent_note = ""
            mode = body.get("mode", "rules")
            if mode != "rules":
                try:
                    from traptrail.agent import run_agent
                    agent_rep = run_agent(
                        events,
                        hits,
                        verdict,
                        mode="light" if mode == "offline" else mode,
                        offline=(mode == "offline"),
                    )
                    agent_note = f"{agent_rep.get('model_used', 'unknown')} — {agent_rep.get('summary', '')}"
                except Exception as ex:
                    agent_note = f"Agent fallback to rules-only ({ex})"

            html_p, json_p = write_reports(sample_name.replace(".json", ""), verdict, timeline, playbook, ctx, agent_rep)
            bundle_name = ""
            if body.get("bundle"):
                zp = create_evidence_bundle(html_p, json_p)
                bundle_name = Path(zp).name

            self._send_json({
                "silent": False,
                "severity": verdict.get("severity", "LOW"),
                "verdict": verdict.get("summary", ""),
                "mitre": verdict.get("mitre", []),
                "evidence": verdict.get("evidence", []),
                "gaps": verdict.get("gaps", []),
                "next_step": (playbook[0] if isinstance(playbook, list) and playbook else str(playbook)),
                "timeline": timeline,
                "agent_note": agent_note,
                "html_report": html_p,
                "html_name": Path(html_p).name,
                "bundle_name": bundle_name,
            })
        elif self.path == "/api/forward":
            try:
                count = forward_alerts()
                self._send_json({"message": f"Forwarded {count} alert(s) to http://127.0.0.1:8787/ingest"})
            except Exception as ex:
                self._send_json({"message": f"Forward failed (is --serve running?): {ex}"}, code=500)
        else:
            self.send_error(404)

    def log_message(self, _fmt, *_args):
        return


def launch_gui(host: str = "127.0.0.1", port: int = 8788, open_browser: bool = True):
    url = f"http://{host}:{port}"
    srv = HTTPServer((host, port), _TrapTrailGUIHandler)
    print(f"[gui] TrapTrail dashboard running at {url} (Ctrl+C to stop)")
    if open_browser:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[gui] Stopped.")