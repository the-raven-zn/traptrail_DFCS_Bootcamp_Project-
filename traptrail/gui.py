"""Full local web GUI for TrapTrail (stdlib http.server, zero extra dependencies)."""
import json
import subprocess
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlparse

from traptrail.decoy import (
    check_bait_integrity,
    check_decoy,
    list_local_users,
    setup_decoy,
)
from traptrail.forwarder import forward_alerts

HTML_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>TrapTrail — Full SOC Dashboard</title>
<style>
  :root { --bg:#0b1120; --card:#111827; --card2:#1e293b; --border:#334155; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --crit:#ef4444; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }
  header { padding:16px 24px; border-bottom:1px solid var(--border); background:#0f172a; display:flex; justify-content:space-between; align-items:center; }
  header h1 { margin:0; font-size:1.3rem; }
  header .sub { color:var(--muted); font-size:.85rem; }
  .wrap { max-width:1100px; margin:0 auto; padding:20px 24px; }
  .tabs { display:flex; gap:8px; margin-bottom:16px; flex-wrap:wrap; }
  .tab { background:var(--card); border:1px solid var(--border); color:var(--text); padding:8px 14px; border-radius:6px; cursor:pointer; font-size:.88rem; }
  .tab.active { background:#0284c7; border-color:#0284c7; font-weight:600; }
  .panel { display:none; }
  .panel.active { display:block; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; margin-bottom:16px; }
  .row { display:flex; gap:10px; flex-wrap:wrap; align-items:center; }
  select, input[type=text], button { background:var(--bg); color:var(--text); border:1px solid var(--border); border-radius:6px; padding:8px 12px; font-size:.88rem; }
  input[type=text] { min-width:260px; }
  button { cursor:pointer; background:#0284c7; border-color:#0284c7; font-weight:600; }
  button.sec { background:transparent; border-color:var(--border); font-weight:500; }
  button:hover { opacity:.9; }
  pre { background:#020617; border:1px solid var(--border); border-radius:6px; padding:12px; overflow:auto; font-size:.82rem; white-space:pre-wrap; max-height:420px; }
  table { width:100%; border-collapse:collapse; font-size:.86rem; }
  th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-weight:600; }
  a { color:var(--accent); text-decoration:none; }
  a:hover { text-decoration:underline; }
  .muted { color:var(--muted); font-size:.85rem; }
  .pill { padding:2px 8px; border-radius:999px; font-size:.75rem; font-weight:600; background:var(--card2); }
</style>
</head>
<body>
<header>
  <div>
    <h1>TrapTrail</h1>
    <div class="sub">Full Local Console &mdash; Honeytoken Detection, Integrity, Evidence &amp; Forwarder</div>
  </div>
  <span class="pill">127.0.0.1</span>
</header>

<div class="wrap">
  <div class="tabs">
    <button class="tab active" onclick="showTab('analyze', this)">Analyze</button>
    <button class="tab" onclick="showTab('decoy', this)">Decoy &amp; Integrity</button>
    <button class="tab" onclick="showTab('alerts', this)">Alerts &amp; SIEM</button>
    <button class="tab" onclick="showTab('reports', this)">Reports &amp; Bundles</button>
    <button class="tab" onclick="showTab('watch', this)">Live Watch</button>
  </div>

  <!-- ANALYZE -->
  <div id="tab-analyze" class="panel active">
    <div class="card">
      <strong>Run TrapTrail Pipeline</strong>
      <p class="muted" style="margin:6px 0 12px;">Executes the full CLI pipeline (detector &rarr; alert &rarr; context &rarr; verdict &rarr; timeline &rarr; playbook &rarr; report).</p>
      <div class="row">
        <select id="sampleSel"></select>
        <select id="agentMode">
          <option value="rules">Rules-only (no LLM)</option>
          <option value="offline">Agent: offline (Ollama qwen2.5:3b)</option>
          <option value="light">Agent: light (Gemini waterfall)</option>
          <option value="advanced">Agent: advanced (Gemini waterfall)</option>
        </select>
        <label class="row" style="gap:6px;"><input type="checkbox" id="repChk" checked /> --report</label>
        <label class="row" style="gap:6px;"><input type="checkbox" id="bunChk" checked /> --bundle</label>
        <button onclick="runAnalyze()">Run Analysis</button>
      </div>
    </div>
    <div class="card">
      <div class="row" style="justify-content:space-between;">
        <strong>Output</strong>
        <span id="analyzeStatus" class="muted">Idle</span>
      </div>
      <pre id="analyzeOut">Select a sample and click Run Analysis.</pre>
    </div>
  </div>

  <!-- DECOY -->
  <div id="tab-decoy" class="panel">
    <div class="card">
      <div class="row" style="justify-content:space-between;">
        <strong>Decoy Account &amp; Bait-File Check (netapi32.dll + SHA-256)</strong>
        <div class="row">
          <button onclick="loadDecoy()">Refresh Check</button>
          <button class="sec" onclick="runSetup()">Setup Decoy (Admin)</button>
        </div>
      </div>
      <pre id="decoyOut">Loading...</pre>
    </div>
    <div class="card">
      <div class="row" style="justify-content:space-between;">
        <strong>Local Users (NetUserEnum)</strong>
        <button class="sec" onclick="loadUsers()">Refresh Users</button>
      </div>
      <div id="usersBox" style="margin-top:10px;"></div>
    </div>
  </div>

  <!-- ALERTS -->
  <div id="tab-alerts" class="panel">
    <div class="card">
      <strong>SIEM Forwarder</strong>
      <p class="muted" style="margin:6px 0 12px;">Ships grouped alerts from <code>alerts.jsonl</code> to any HTTP ingest endpoint (e.g., <code>python -m traptrail.forwarder --serve</code>).</p>
      <div class="row">
        <input type="text" id="fwdUrl" value="http://127.0.0.1:8787/ingest" />
        <button onclick="sendForward()">Forward alerts.jsonl</button>
        <button class="sec" onclick="loadAlerts()">Reload alerts.jsonl</button>
      </div>
      <div id="fwdStatus" class="muted" style="margin-top:8px;"></div>
    </div>
    <div class="card">
      <strong>alerts.jsonl</strong>
      <pre id="alertsOut">Loading...</pre>
    </div>
  </div>

  <!-- REPORTS -->
  <div id="tab-reports" class="panel">
    <div class="card">
      <div class="row" style="justify-content:space-between;">
        <strong>Saved Reports &amp; Evidence Bundles (reports/)</strong>
        <button class="sec" onclick="loadReports()">Refresh List</button>
      </div>
      <div id="reportsBox" style="margin-top:10px;"></div>
    </div>
  </div>

  <!-- WATCH -->
  <div id="tab-watch" class="panel">
    <div class="card">
      <strong>Live Windows Security Log Watcher (wevtapi.dll)</strong>
      <p class="muted" style="margin:8px 0;">Reading the live Windows Security event log requires an <strong>Administrator</strong> PowerShell session. Run this command to stream real-time alerts into the console and <code>alerts.jsonl</code>:</p>
      <pre>traptrail watch</pre>
      <p class="muted">Monitored Event IDs: 4625, 4648, 4776, 4720, 4722, 4723, 4724, 4732, 1102, 4719.</p>
    </div>
  </div>
</div>

<script>
function showTab(name, btn) {
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.getElementById('tab-' + name).classList.add('active');
  btn.classList.add('active');
  if (name === 'decoy') { loadDecoy(); loadUsers(); }
  if (name === 'alerts') { loadAlerts(); }
  if (name === 'reports') { loadReports(); }
}

async function loadSamples() {
  const r = await fetch('/api/samples');
  const list = await r.json();
  document.getElementById('sampleSel').innerHTML = list.map(s => `<option value="${s}">${s}</option>`).join('');
}

async function runAnalyze() {
  const sample = document.getElementById('sampleSel').value;
  const mode = document.getElementById('agentMode').value;
  const report = document.getElementById('repChk').checked;
  const bundle = document.getElementById('bunChk').checked;
  document.getElementById('analyzeStatus').textContent = 'Running...';
  document.getElementById('analyzeOut').textContent = 'Executing traptrail analyze...';
  const r = await fetch('/api/analyze', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ sample, mode, report, bundle })
  });
  const d = await r.json();
  document.getElementById('analyzeStatus').textContent = 'Exit code: ' + d.rc;
  document.getElementById('analyzeOut').textContent = d.output || '(no output)';
}

async function loadDecoy() {
  const r = await fetch('/api/status');
  const d = await r.json();
  document.getElementById('decoyOut').textContent = JSON.stringify(d, null, 2);
}

async function runSetup() {
  const r = await fetch('/api/setup', { method: 'POST' });
  const d = await r.json();
  document.getElementById('decoyOut').textContent = JSON.stringify(d, null, 2);
}

async function loadUsers() {
  const r = await fetch('/api/users');
  const list = await r.json();
  if (list.length && list[0].error) {
    document.getElementById('usersBox').innerHTML = `<pre>${list[0].error}</pre>`;
    return;
  }
  const rows = list.map(u => `<tr><td>${u.name}</td><td>${u.disabled ? 'Disabled' : 'Enabled'}</td></tr>`).join('');
  document.getElementById('usersBox').innerHTML = `<table><tr><th>Account</th><th>Status</th></tr>${rows}</table>`;
}

async function loadAlerts() {
  const r = await fetch('/api/alerts');
  const d = await r.json();
  document.getElementById('alertsOut').textContent = d.content || '(alerts.jsonl is empty or missing)';
}

async function sendForward() {
  const url = document.getElementById('fwdUrl').value.trim();
  const r = await fetch('/api/forward', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ url })
  });
  const d = await r.json();
  document.getElementById('fwdStatus').textContent = d.message;
}

async function loadReports() {
  const r = await fetch('/api/reports');
  const list = await r.json();
  if (!list.length) {
    document.getElementById('reportsBox').innerHTML = '<div class="muted">No reports generated yet.</div>';
    return;
  }
  const rows = list.map(f =>
    `<tr><td><a href="/reports/${f.name}" target="_blank">${f.name}</a></td><td>${f.size} bytes</td></tr>`
  ).join('');
  document.getElementById('reportsBox').innerHTML = `<table><tr><th>File</th><th>Size</th></tr>${rows}</table>`;
}

loadSamples();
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
            self._send_json({"decoy": check_decoy(), "bait": check_bait_integrity()})
        elif parsed.path == "/api/users":
            self._send_json(list_local_users())
        elif parsed.path == "/api/alerts":
            p = Path("alerts.jsonl")
            self._send_json({"content": p.read_text(encoding="utf-8") if p.exists() else ""})
        elif parsed.path == "/api/reports":
            rdir = Path("reports")
            files = []
            if rdir.exists():
                for p in sorted(rdir.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
                    if p.is_file():
                        files.append({"name": p.name, "size": p.stat().st_size})
            self._send_json(files)
        elif parsed.path.startswith("/reports/"):
            fname = Path(parsed.path.replace("/reports/", "")).name
            fpath = Path("reports") / fname
            if not fpath.exists():
                self.send_error(404)
                return
            if fname.endswith(".zip"):
                ctype = "application/zip"
            elif fname.endswith(".json"):
                ctype = "application/json; charset=utf-8"
            else:
                ctype = "text/html; charset=utf-8"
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
            cmd = [sys.executable, "-m", "traptrail.cli", "analyze", "--events", f"samples/{sample_name}"]
            mode = body.get("mode", "rules")
            if mode == "offline":
                cmd += ["--agent", "--offline"]
            elif mode in ("light", "advanced"):
                cmd += ["--agent", "--mode", mode]
            if body.get("report"):
                cmd.append("--report")
            if body.get("bundle"):
                cmd.append("--bundle")
            proc = subprocess.run(cmd, capture_output=True, text=True)
            out = (proc.stdout or "") + (("\n" + proc.stderr) if proc.stderr else "")
            self._send_json({"rc": proc.returncode, "output": out.strip()})
        elif self.path == "/api/setup":
            self._send_json(setup_decoy())
        elif self.path == "/api/forward":
            url = body.get("url") or "http://127.0.0.1:8787/ingest"
            try:
                count = forward_alerts(url=url)
                self._send_json({"message": f"Forwarded {count} alert(s) to {url}"})
            except Exception as ex:
                self._send_json({"message": f"Forward failed (is receiver running?): {ex}"}, code=500)
        else:
            self.send_error(404)

    def log_message(self, _fmt, *_args):
        return


def launch_gui(host: str = "127.0.0.1", port: int = 8788, open_browser: bool = True):
    url = f"http://{host}:{port}"
    srv = HTTPServer((host, port), _TrapTrailGUIHandler)
    print(f"[gui] TrapTrail full dashboard running at {url} (Ctrl+C to stop)")
    if open_browser:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[gui] Stopped.")