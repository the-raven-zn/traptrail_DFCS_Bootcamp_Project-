"""Upgraded local SOC web GUI for TrapTrail (stdlib http.server, zero extra dependencies)."""
import json
import secrets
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
from traptrail.ai_summary import get_summary_state, run_summary_pass, set_summary_mode, start_background_summary
from traptrail.forwarder import forward_alerts

SESSION_TOKEN = secrets.token_hex(16)

HTML_PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>TrapTrail: Windows Honeytoken Detection, Integrity Verification &amp; Forensic Triage Toolkit</title>
<style>
  :root {
    --bg:#090e1a; --surface:#111827; --surface2:#1b2436; --border:#273449;
    --text:#e5e7eb; --muted:#94a3b8; --accent:#38bdf8; --accent-dim:#0284c7;
    --ok:#22c55e; --warn:#f59e0b; --crit:#ef4444; --low:#60a5fa;
  }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); }
  header { padding:14px 24px; border-bottom:1px solid var(--border); background:#0d1424; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; }
  .brand { display:flex; align-items:center; gap:10px; }
  .logo { width:30px; height:30px; border-radius:8px; background:linear-gradient(135deg,#0284c7,#22c55e); display:grid; place-items:center; font-weight:800; color:#fff; font-size:.95rem; }
  header h1 { margin:0; font-size:1.15rem; letter-spacing:.2px; }
  header .sub { color:var(--muted); font-size:.8rem; }
  .wrap { max-width:1160px; margin:0 auto; padding:18px 24px 40px; }
  .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:12px; margin-bottom:18px; }
  .kpi { background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }
  .kpi .label { color:var(--muted); font-size:.76rem; text-transform:uppercase; letter-spacing:.6px; }
  .kpi .val { margin-top:6px; font-size:1.05rem; font-weight:700; display:flex; align-items:center; gap:8px; }
  .dot { width:9px; height:9px; border-radius:50%; display:inline-block; background:var(--muted); }
  .dot.ok { background:var(--ok); } .dot.warn { background:var(--warn); } .dot.crit { background:var(--crit); }
  .tabs { display:flex; gap:8px; margin-bottom:16px; flex-wrap:wrap; border-bottom:1px solid var(--border); padding-bottom:10px; }
  .tab { background:transparent; border:1px solid transparent; color:var(--muted); padding:8px 14px; border-radius:6px; cursor:pointer; font-size:.88rem; font-weight:500; }
  .tab:hover { color:var(--text); background:var(--surface); }
  .tab.active { background:var(--surface2); border-color:var(--border); color:var(--accent); font-weight:600; }
  .panel { display:none; } .panel.active { display:block; }
  .card { background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:16px; margin-bottom:16px; }
  .row { display:flex; gap:10px; flex-wrap:wrap; align-items:center; }
  .between { justify-content:space-between; }
  select, input[type=text], input[type=search], button {
    background:var(--bg); color:var(--text); border:1px solid var(--border); border-radius:6px; padding:8px 12px; font-size:.86rem;
  }
  input[type=text], input[type=search] { min-width:240px; }
  button { cursor:pointer; background:var(--accent-dim); border-color:var(--accent-dim); font-weight:600; color:#fff; }
  button.sec { background:transparent; border-color:var(--border); color:var(--text); font-weight:500; }
  button:disabled { opacity:.5; cursor:not-allowed; }
  button:hover:not(:disabled) { filter:brightness(1.1); }
  .badge { display:inline-block; padding:3px 10px; border-radius:999px; font-size:.76rem; font-weight:700; letter-spacing:.4px; }
  .sev-CRITICAL { background:#7f1d1d; color:#fecaca; }
  .sev-HIGH { background:#7c2d12; color:#fed7aa; }
  .sev-MEDIUM { background:#713f12; color:#fef08a; }
  .sev-LOW { background:#1e3a8a; color:#bfdbfe; }
  .sev-NONE { background:#14532d; color:#bbf7d0; }
  .pill { display:inline-block; padding:2px 8px; border-radius:999px; font-size:.75rem; background:var(--surface2); border:1px solid var(--border); color:var(--accent); margin-right:6px; margin-bottom:4px; }
  .grid2 { display:grid; grid-template-columns:160px 1fr; gap:8px 12px; font-size:.88rem; margin-top:10px; }
  .k { color:var(--muted); }
  pre { background:#020617; border:1px solid var(--border); border-radius:6px; padding:12px; overflow:auto; font-size:.81rem; white-space:pre-wrap; max-height:380px; margin:10px 0 0; }
  table { width:100%; border-collapse:collapse; font-size:.85rem; margin-top:10px; }
  th, td { text-align:left; padding:9px 10px; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-weight:600; font-size:.78rem; text-transform:uppercase; letter-spacing:.4px; }
  tr:hover td { background:rgba(255,255,255,.02); }
  a { color:var(--accent); text-decoration:none; } a:hover { text-decoration:underline; }
  .muted { color:var(--muted); font-size:.84rem; }
  .btn-link { display:inline-block; padding:6px 12px; border-radius:6px; border:1px solid var(--border); background:var(--surface2); font-size:.83rem; margin-right:8px; }
  .toast { position:fixed; bottom:20px; right:20px; background:var(--surface2); border:1px solid var(--border); color:var(--text); padding:10px 16px; border-radius:8px; font-size:.85rem; box-shadow:0 8px 24px rgba(0,0,0,.4); display:none; z-index:99; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="logo">TT</div>
    <div>
      <h1>TrapTrail</h1>
      <div class="sub">Windows Honeytoken Detection, Integrity Verification &amp; Forensic Triage Toolkit</div>
    </div>
  </div>
  <div class="row">
    <span class="pill" style="color:var(--ok);">Loopback Only &bull; 127.0.0.1</span>
    <button class="sec" onclick="refreshAll()">Refresh All</button>
  </div>
</header>

<div class="wrap">
  <div class="kpis">
    <div class="kpi"><div class="label">Decoy Account</div><div class="val" id="kpiDecoy"><span class="dot"></span>Checking...</div></div>
    <div class="kpi"><div class="label">Bait File Integrity</div><div class="val" id="kpiBait"><span class="dot"></span>Checking...</div></div>
    <div class="kpi"><div class="label">Recorded Alerts</div><div class="val" id="kpiAlerts">&mdash;</div></div>
    <div class="kpi"><div class="label">Saved Artifacts</div><div class="val" id="kpiReports">&mdash;</div></div>
  </div>

  <div class="card" id="aiSummaryCard">
    <div class="row between" style="margin-bottom:8px;">
      <strong>Live AI Summary (20s pass + instant alert trigger)</strong>
      <div class="row">
        <select id="aiSumMode" onchange="changeAiMode()">
          <option value="offline">Ollama (qwen2.5:3b)</option>
          <option value="light">Gemini (light)</option>
          <option value="advanced">Gemini (advanced)</option>
          <option value="rules">Rules-only</option>
        </select>
        <button class="sec" onclick="pollAiSummary(true)">Refresh Now</button>
      </div>
    </div>
    <div id="aiSummaryText" style="font-size:.9rem;line-height:1.45;">Loading live summary...</div>
    <div id="aiSummaryMeta" class="muted" style="margin-top:8px;font-size:.78rem;">—</div>
  </div>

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
      <div class="row between" style="margin-bottom:10px;">
        <strong>Run Analysis Pipeline</strong>
        <span id="analyzeStatus" class="muted">Idle</span>
      </div>
      <div class="row">
        <select id="sampleSel"></select>
        <select id="agentMode">
          <option value="rules">Rules-only (no LLM)</option>
          <option value="offline">Agent: offline (Ollama qwen2.5:3b)</option>
          <option value="light">Agent: light (Gemini waterfall)</option>
          <option value="advanced">Agent: advanced (Gemini waterfall)</option>
        </select>
        <label class="row" style="gap:6px;font-size:.86rem;"><input type="checkbox" id="repChk" checked /> --report</label>
        <label class="row" style="gap:6px;font-size:.86rem;"><input type="checkbox" id="bunChk" checked /> --bundle</label>
        <button id="runBtn" onclick="runAnalyze()">Run Analysis</button>
      </div>
    </div>

    <div class="card" id="structuredCard" style="display:none;">
      <div class="row between">
        <strong>Incident Summary</strong>
        <span id="sevBadge" class="badge sev-NONE">NONE</span>
      </div>
      <div id="summaryGrid" class="grid2"></div>
      <div id="artifactLinks" style="margin-top:14px;"></div>
      <div id="timelineWrap" style="margin-top:14px;display:none;">
        <div class="k" style="font-size:.82rem;margin-bottom:4px;">Timeline</div>
        <pre id="timelineOut" style="margin-top:0;"></pre>
      </div>
    </div>

    <div class="card">
      <div class="row between">
        <strong>Console Output</strong>
        <button class="sec" onclick="toggleRaw()">Show / Hide Raw CLI</button>
      </div>
      <pre id="analyzeOut">Select a sample and click Run Analysis.</pre>
    </div>
  </div>

  <!-- DECOY -->
  <div id="tab-decoy" class="panel">
    <div class="card">
      <div class="row between">
        <strong>Decoy Account &amp; Bait-File Check (netapi32.dll + SHA-256)</strong>
        <div class="row">
          <button onclick="loadDecoy()">Refresh Check</button>
          <button class="sec" onclick="runSetup()">Setup Decoy (Admin)</button>
        </div>
      </div>
      <pre id="decoyOut">Loading...</pre>
    </div>
    <div class="card">
      <div class="row between">
        <strong>Local Users (NetUserEnum)</strong>
        <button class="sec" onclick="loadUsers()">Refresh Users</button>
      </div>
      <div id="usersBox"></div>
    </div>
  </div>

  <!-- ALERTS -->
  <div id="tab-alerts" class="panel">
    <div class="card">
      <strong>SIEM Forwarder</strong>
      <p class="muted" style="margin:6px 0 12px;">Ships grouped alerts from <code>alerts.jsonl</code> via HTTP POST (mock receiver: <code>python -m traptrail.forwarder --serve</code>).</p>
      <div class="row">
        <input type="text" id="fwdUrl" value="http://127.0.0.1:8787/ingest" />
        <button onclick="sendForward()">Forward Alerts</button>
        <button class="sec" onclick="loadAlerts()">Reload</button>
        <button class="sec" onclick="toggleAlertRaw()">Toggle Raw JSONL</button>
      </div>
    </div>
    <div class="card">
      <div class="row between">
        <strong>Alert Stream</strong>
        <input type="search" id="alertFilter" placeholder="Filter by event ID or reason..." oninput="renderAlerts()" />
      </div>
      <div id="alertsTableWrap"></div>
      <pre id="alertsRaw" style="display:none;"></pre>
    </div>
  </div>

  <!-- REPORTS -->
  <div id="tab-reports" class="panel">
    <div class="card">
      <div class="row between">
        <strong>Saved Reports &amp; Evidence Bundles (reports/)</strong>
        <div class="row">
          <input type="search" id="reportFilter" placeholder="Search filename..." oninput="renderReports()" />
          <button class="sec" onclick="loadReports()">Refresh</button>
        </div>
      </div>
      <div id="reportsBox"></div>
    </div>
  </div>

  <!-- WATCH -->
  <div id="tab-watch" class="panel">
    <div class="card">
      <strong>Live Windows Security Log Watcher (wevtapi.dll)</strong>
      <p class="muted" style="margin:8px 0;">Live Security log access requires an <strong>Administrator</strong> PowerShell prompt. Run:</p>
      <pre>traptrail watch</pre>
      <p class="muted" style="margin-top:10px;">Monitored Event IDs: <code>4625</code>, <code>4648</code>, <code>4776</code>, <code>4720</code>, <code>4722</code>, <code>4723</code>, <code>4724</code>, <code>4732</code>, <code>1102</code>, <code>4719</code>.</p>
    </div>
  </div>
</div>

<div id="toast" class="toast"></div>

<script>
const CSRF_TOKEN = "__CSRF_TOKEN__";
let cachedAlerts = [];
let rawAlertsText = "";
let cachedReports = [];

function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(window._t);
  window._t = setTimeout(() => el.style.display = 'none', 3200);
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function apiPost(path, body) {
  return fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-TrapTrail-Token': CSRF_TOKEN },
    body: JSON.stringify(body || {})
  });
}

function showTab(name, btn) {
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.getElementById('tab-' + name).classList.add('active');
  btn.classList.add('active');
  if (name === 'decoy') { loadDecoy(); loadUsers(); }
  if (name === 'alerts') loadAlerts();
  if (name === 'reports') loadReports();
}

function toggleRaw() {
  const el = document.getElementById('analyzeOut');
  el.style.display = el.style.display === 'none' ? 'block' : 'none';
}

function toggleAlertRaw() {
  const raw = document.getElementById('alertsRaw');
  const tbl = document.getElementById('alertsTableWrap');
  const showRaw = raw.style.display === 'none';
  raw.style.display = showRaw ? 'block' : 'none';
  tbl.style.display = showRaw ? 'none' : 'block';
}

async function loadSamples() {
  const list = await (await fetch('/api/samples')).json();
  document.getElementById('sampleSel').innerHTML = list.map(s => `<option value="${esc(s)}">${esc(s)}</option>`).join('');
}

async function loadDecoy() {
  const d = await (await fetch('/api/status')).json();
  document.getElementById('decoyOut').textContent = JSON.stringify(d, null, 2);

  const ds = String(d.decoy?.status || '');
  const dc = ds.startsWith('OK') ? 'ok' : (ds.startsWith('ALERT') ? 'crit' : 'warn');
  document.getElementById('kpiDecoy').innerHTML = `<span class="dot ${dc}"></span>${esc(d.decoy?.account || '—')} (${dc === 'ok' ? 'OK' : ds.split(' ')[0]})`;

  const bs = String(d.bait?.status || '');
  const bc = bs.startsWith('OK') ? 'ok' : (bs.startsWith('ALERT') ? 'crit' : 'warn');
  document.getElementById('kpiBait').innerHTML = `<span class="dot ${bc}"></span>${esc(bs.split(' ')[0] || '—')}`;
}

async function runSetup() {
  const d = await (await apiPost('/api/setup')).json();
  document.getElementById('decoyOut').textContent = JSON.stringify(d, null, 2);
  toast('Setup completed (check output for Admin requirement).');
  loadDecoy();
}

async function loadUsers() {
  const list = await (await fetch('/api/users')).json();
  if (list.length && list[0].error) {
    document.getElementById('usersBox').innerHTML = `<pre>${esc(list[0].error)}</pre>`;
    return;
  }
  const rows = list.map(u => `<tr><td>${esc(u.name)}</td><td>${u.disabled ? '<span class="badge sev-NONE">Disabled</span>' : '<span class="badge sev-MEDIUM">Enabled</span>'}</td></tr>`).join('');
  document.getElementById('usersBox').innerHTML = `<table><tr><th>Account</th><th>Status</th></tr>${rows}</table>`;
}

async function loadAlerts() {
  const d = await (await fetch('/api/alerts')).json();
  rawAlertsText = d.content || '';
  cachedAlerts = d.items || [];
  document.getElementById('kpiAlerts').textContent = cachedAlerts.length;
  document.getElementById('alertsRaw').textContent = rawAlertsText || '(alerts.jsonl is empty or missing)';
  renderAlerts();
}

function renderAlerts() {
  const q = (document.getElementById('alertFilter').value || '').toLowerCase();
  const rows = cachedAlerts.filter(a => JSON.stringify(a).toLowerCase().includes(q));
  if (!rows.length) {
    document.getElementById('alertsTableWrap').innerHTML = '<p class="muted" style="margin-top:10px;">No matching alerts.</p>';
    return;
  }
  const html = rows.map(a =>
    `<tr><td>${esc(a.time || '')}</td><td><span class="pill">${esc(a.event_id ?? '')}</span></td><td>${esc(a.reason || '')}</td><td>${esc(a.grouped_alerts ?? 1)}</td></tr>`
  ).join('');
  document.getElementById('alertsTableWrap').innerHTML = `<table><tr><th>Timestamp</th><th>Event ID</th><th>Reason</th><th>Grouped</th></tr>${html}</table>`;
}

async function sendForward() {
  const url = document.getElementById('fwdUrl').value.trim();
  const d = await (await apiPost('/api/forward', { url })).json();
  toast(d.message);
}

async function loadReports() {
  cachedReports = await (await fetch('/api/reports')).json();
  document.getElementById('kpiReports').textContent = cachedReports.length;
  renderReports();
}

function renderReports() {
  const q = (document.getElementById('reportFilter').value || '').toLowerCase();
  const list = cachedReports.filter(f => f.name.toLowerCase().includes(q));
  if (!list.length) {
    document.getElementById('reportsBox').innerHTML = '<p class="muted" style="margin-top:10px;">No matching reports.</p>';
    return;
  }
  const rows = list.map(f =>
    `<tr><td><a href="/reports/${encodeURIComponent(f.name)}" target="_blank">${esc(f.name)}</a></td><td>${esc(f.kind)}</td><td>${f.size.toLocaleString()} B</td></tr>`
  ).join('');
  document.getElementById('reportsBox').innerHTML = `<table><tr><th>File</th><th>Type</th><th>Size</th></tr>${rows}</table>`;
}

async function runAnalyze() {
  const btn = document.getElementById('runBtn');
  btn.disabled = true;
  document.getElementById('analyzeStatus').textContent = 'Running...';
  document.getElementById('analyzeOut').textContent = 'Executing traptrail analyze...';

  try {
    const sample = document.getElementById('sampleSel').value;
    const mode = document.getElementById('agentMode').value;
    const report = document.getElementById('repChk').checked;
    const bundle = document.getElementById('bunChk').checked;
    const d = await (await apiPost('/api/analyze', { sample, mode, report, bundle })).json();

    document.getElementById('analyzeStatus').textContent = `Exit code: ${d.rc}`;
    document.getElementById('analyzeOut').textContent = d.output || '(no output)';

    const card = document.getElementById('structuredCard');
    card.style.display = 'block';
    const badge = document.getElementById('sevBadge');
    const sev = d.summary?.severity || 'NONE';
    badge.className = 'badge sev-' + sev;
    badge.textContent = sev;

    if (d.summary) {
      const mitre = (d.summary.mitre || []).map(m => `<span class="pill">${esc(m)}</span>`).join('') || '—';
      document.getElementById('summaryGrid').innerHTML =
        `<div class="k">Verdict</div><div>${esc(d.summary.verdict || 'No alerts triggered (silent).')}</div>` +
        `<div class="k">MITRE ATT&amp;CK</div><div>${mitre}</div>` +
        `<div class="k">Evidence</div><div>${esc((d.summary.evidence || []).join('; ') || '—')}</div>` +
        `<div class="k">Could not determine</div><div>${esc((d.summary.gaps || []).join('; ') || '—')}</div>` +
        `<div class="k">Next step</div><div>${esc(d.summary.next_step || '—')}</div>`;
      const tl = d.summary.timeline || [];
      if (tl.length) {
        document.getElementById('timelineWrap').style.display = 'block';
        document.getElementById('timelineOut').textContent = tl.join('\\n');
      } else {
        document.getElementById('timelineWrap').style.display = 'none';
      }
    } else {
      document.getElementById('summaryGrid').innerHTML =
        `<div class="k">Result</div><div>No structured JSON report generated for this run (likely silent false-positive or --report disabled).</div>`;
      document.getElementById('timelineWrap').style.display = 'none';
    }

    let links = '';
    if (d.html_name) links += `<a class="btn-link" href="/reports/${encodeURIComponent(d.html_name)}" target="_blank">Open HTML Report</a>`;
    if (d.bundle_name) links += `<a class="btn-link" href="/reports/${encodeURIComponent(d.bundle_name)}" target="_blank">Download .bundle.zip</a>`;
    document.getElementById('artifactLinks').innerHTML = links;

    toast('Analysis finished.');
    loadAlerts();
    loadReports();
  } finally {
    btn.disabled = false;
  }
}

function refreshAll() {
  loadSamples();
  loadDecoy();
  loadAlerts();
  loadReports();
}

async function pollAiSummary(force) {
  try {
    const d = force
      ? await (await apiPost('/api/ai-summary-mode', { refresh: true })).json()
      : await (await fetch('/api/ai-summary')).json();
    document.getElementById('aiSummaryText').textContent = d.summary || 'No summary yet.';
    document.getElementById('aiSummaryMeta').textContent =
      `Model: ${d.model} | Trigger: ${d.trigger} | Alerts: ${d.alert_count} | Updated: ${d.updated_at || 'pending'}`;
  } catch (e) {}
}
async function changeAiMode() {
  const mode = document.getElementById('aiSumMode').value;
  const d = await (await apiPost('/api/ai-summary-mode', { mode })).json();
  document.getElementById('aiSummaryText').textContent = d.summary || 'No summary yet.';
  document.getElementById('aiSummaryMeta').textContent =
    `Model: ${d.model} | Trigger: ${d.trigger} | Alerts: ${d.alert_count} | Updated: ${d.updated_at || 'pending'}`;
}
refreshAll();
pollAiSummary(false);
setInterval(() => pollAiSummary(false), 3000);
</script>
</body>
</html>
"""


def _extract_summary(json_path: Path | None) -> dict | None:
    if not json_path or not json_path.exists():
        return None
    try:
        data = json.loads(json_path.read_text(encoding="utf-8"))
        v = data.get("verdict", data) if isinstance(data, dict) else {}
        pb = data.get("playbook", []) if isinstance(data, dict) else []
        tl = data.get("timeline", []) if isinstance(data, dict) else []
        next_step = pb[0] if isinstance(pb, list) and pb else (str(pb) if pb else "")
        mitre = v.get("mitre", v.get("mitre_attack", []))
        if isinstance(mitre, str):
            mitre = [mitre]
        ev = v.get("evidence", [])
        if isinstance(ev, str):
            ev = [ev]
        gaps = v.get("gaps", v.get("could_not_determine", []))
        if isinstance(gaps, str):
            gaps = [gaps]
        return {
            "severity": str(v.get("severity", data.get("severity", "NONE"))).upper(),
            "verdict": v.get("summary", v.get("verdict", "")),
            "mitre": mitre,
            "evidence": ev,
            "gaps": gaps,
            "next_step": next_step,
            "timeline": tl if isinstance(tl, list) else [str(tl)],
        }
    except Exception:
        return None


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
        if parsed.path.startswith("/canary/"):
            import datetime
            token = Path(parsed.path).name
            ts = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
            alert = {
                "time": ts,
                "event_id": 4663,
                "reason": "CANARY_OPEN",
                "account": "local_user",
                "source": self.client_address[0],
                "token": token,
            }
            with open("alerts.jsonl", "a", encoding="utf-8") as f:
                f.write(json.dumps(alert) + "\n")
            png = (
                b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01"
                b"\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15c4\x00\x00"
                b"\x00\nIDATx\x9cc\x00\x01\x00\x00\x05\x00\x01\r\n-\xb4"
                b"\x00\x00\x00\x00IEND\xaeB`\x82"
            )
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(png)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(png)
            return
        if parsed.path == "/":
            raw = HTML_PAGE.replace("__CSRF_TOKEN__", SESSION_TOKEN).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif parsed.path == "/api/ai-summary":
            self._send_json(get_summary_state())
        elif parsed.path == "/api/samples":
            samples = sorted(p.name for p in Path("samples").glob("*.json"))
            self._send_json(samples)
        elif parsed.path == "/api/status":
            self._send_json({"decoy": check_decoy(), "bait": check_bait_integrity()})
        elif parsed.path == "/api/users":
            self._send_json(list_local_users())
        elif parsed.path == "/api/alerts":
            p = Path("alerts.jsonl")
            content = p.read_text(encoding="utf-8") if p.exists() else ""
            items = []
            for line in content.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    items.append(json.loads(line))
                except Exception:
                    pass
            self._send_json({"content": content, "items": items[::-1]})
        elif parsed.path == "/api/reports":
            rdir = Path("reports")
            files = []
            if rdir.exists():
                for p in sorted(rdir.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
                    if p.is_file():
                        kind = "Bundle" if p.name.endswith(".zip") else ("HTML" if p.name.endswith(".html") else "JSON")
                        files.append({"name": p.name, "size": p.stat().st_size, "kind": kind})
            self._send_json(files)
        elif parsed.path.startswith("/reports/"):
            fname = Path(parsed.path.replace("/reports/", "")).name
            fpath = Path("reports") / fname
            if not fpath.exists():
                self.send_error(404)
                return
            ctype = "application/zip" if fname.endswith(".zip") else ("application/json; charset=utf-8" if fname.endswith(".json") else "text/html; charset=utf-8")
            raw = fpath.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        else:
            self.send_error(404)

    def do_POST(self):
        if self.headers.get("X-TrapTrail-Token") != SESSION_TOKEN:
            self._send_json({"message": "Forbidden: missing or invalid session token."}, code=403)
            return

        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")

        if self.path == "/api/analyze":
            sample_name = Path(body.get("sample", "s4.json")).name
            rdir = Path("reports")
            before = set(p.name for p in rdir.iterdir()) if rdir.exists() else set()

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

            after = set(p.name for p in rdir.iterdir()) if rdir.exists() else set()
            created = sorted(after - before)
            new_json = next((rdir / f for f in created if f.endswith(".json")), None)
            new_html = next((f for f in created if f.endswith(".html")), "")
            new_zip = next((f for f in created if f.endswith(".bundle.zip")), "")

            self._send_json({
                "rc": proc.returncode,
                "output": out.strip(),
                "summary": _extract_summary(new_json),
                "html_name": new_html,
                "bundle_name": new_zip,
            })
        elif self.path == "/api/ai-summary-mode":
            if body.get("refresh"):
                self._send_json(run_summary_pass("manual"))
            else:
                self._send_json(set_summary_mode(body.get("mode", "offline")))
        elif self.path == "/api/setup":
            self._send_json(setup_decoy())
        elif self.path == "/api/forward":
            url = body.get("url") or "http://127.0.0.1:8787/ingest"
            try:
                count = forward_alerts(url=url)
                self._send_json({"message": f"Forwarded {count} alert(s) to {url}"})
            except Exception as ex:
                self._send_json({"message": f"Forward failed: {ex}"}, code=500)
        else:
            self.send_error(404)

    def log_message(self, _fmt, *_args):
        return


def launch_gui(host: str = "127.0.0.1", port: int = 8788, open_browser: bool = True):
    url = f"http://{host}:{port}"
    start_background_summary()
    srv = HTTPServer((host, port), _TrapTrailGUIHandler)
    print(f"[gui] TrapTrail Toolkit running at {url} (Ctrl+C to stop)")
    if open_browser:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[gui] Stopped.")