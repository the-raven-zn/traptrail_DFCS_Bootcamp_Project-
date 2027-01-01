# TrapTrail

**Windows Honeytoken Detection, Integrity Verification & Forensic Triage Toolkit**

TrapTrail is a low-noise Windows deception, detection, and forensic triage toolkit built for defensive security teams and DFCS labs. It deploys local honeytoken artifacts (a disabled decoy account, a baseline-tracked bait file, and a phone-home HTML canary), monitors Windows Security event logs via native Win32 APIs, filters surrounding log noise, produces deterministic MITRE ATT&CK verdicts, packages SHA-256 chain-of-custody evidence bundles, and provides a zero-dependency local web dashboard with optional human-supervised AI triage.

![TrapTrail Local Web Dashboard](docs/screenshots/04_traptrail_gui.png)

## Table of Contents

1. [The Problem TrapTrail Solves](#1-the-problem-traptrail-solves)
2. [How TrapTrail Solves It (Stepwise)](#2-how-traptrail-solves-it-stepwise)
3. [Key Features](#3-key-features)
4. [System Architecture & Pipeline](#4-system-architecture--pipeline)
5. [Project Structure](#5-project-structure)
6. [Prerequisites & Installation](#6-prerequisites--installation)
7. [Quick Start Guide](#7-quick-start-guide)
8. [Stepwise User Manual: Operating TrapTrail](#8-stepwise-user-manual-operating-traptrail)
9. [Stepwise Analysis Manual: Investigating & Verifying Alerts](#9-stepwise-analysis-manual-investigating--verifying-alerts)
10. [Complete CLI Reference](#10-complete-cli-reference)
11. [HTML Canary Bait File (`server_passwords.html`)](#11-html-canary-bait-file-server_passwordshtml)
12. [Sample Scenarios & Validation Results](#12-sample-scenarios--validation-results)
13. [Reports & Evidence Bundles (Chain of Custody)](#13-reports--evidence-bundles-chain-of-custody)
14. [Built-in AI Triage Agent & Prompt-Injection Guardrails](#14-built-in-ai-triage-agent--prompt-injection-guardrails)
15. [SIEM Forwarding & Vigil-SOC Integration](#15-siem-forwarding--vigil-soc-integration)
16. [Automated Testing & CI](#16-automated-testing--ci)
17. [Troubleshooting](#17-troubleshooting)
18. [Known Limitations & Security Notes](#18-known-limitations--security-notes)
19. [Screenshot Gallery](#19-screenshot-gallery)
20. [Team](#20-team)

## 1. The Problem TrapTrail Solves

Defensive security teams and digital forensics labs working on Windows endpoints face four recurring operational challenges:

* **Alert Fatigue & Log Noise:** Raw Windows Security logs generate thousands of routine authentication and system events every hour. High-signal attacker activity (such as touching a decoy account or clearing an audit log) is easily buried beneath benign noise.
* **Blind Spots on Plain-Text Bait Files:** Traditional fake credential files (e.g., `server_passwords.txt`) opened in Notepad cannot execute code or send callbacks, so unauthorized read access goes unnoticed unless Windows Object Access Auditing (Event ID `4663`) and a file SACL are manually configured.
* **Tampering & Volatile Evidence:** Attackers routinely clear the Windows Security log (`1102`) or modify audit policy (`4719`) to cover their tracks. Without immediate off-host forwarding and cryptographic hashing, investigators lose both timeline continuity and chain-of-custody integrity.
* **Untrusted AI Triage Risks:** Passing raw, attacker-controlled log text directly into an LLM creates prompt-injection risk, allowing crafted log fields to hallucinate Event IDs or trick a model into downgrading a `CRITICAL` incident to `LOW`.

## 2. How TrapTrail Solves It (Stepwise)

TrapTrail addresses each problem through a deterministic, seven-stage pipeline:

1. **Deploy Low-Noise Deception (`decoy.py` + `server_passwords.html`):** Creates a disabled decoy account (`backup_admin`), records a SHA-256 and last-access (`atime`) baseline for `server_passwords.txt`, and provides a phone-home HTML canary (`server_passwords.html`) that triggers an immediate alert when opened in a browser.
2. **Capture Events Natively (`wevtapi.dll` / Offline JSON / `/canary/*`):** Reads live Windows Security event logs via Win32 APIs, ingests exported JSON logs offline, or receives HTTP tracking-pixel hits on the loopback `/canary/` endpoint.
3. **Detect High-Signal Behavior (`detector.py` + `alert.py`):** Matches decoy account hits (`4625`, `4722`, `4723`, `4724`), brute-force authentication bursts (`T1110`), canary opens (`4663`), and audit/log tampering (`1102`, `4719`). Groups bursts over a 5-minute window and writes structured alerts to `alerts.jsonl`.
4. **Filter Noise & Resolve Context (`context.py`):** Applies a $\pm 10$ minute analysis window around each hit and resolves raw Security Identifiers (SIDs) into readable account names via `advapi32.dll`.
5. **Enforce Deterministic Verdicts (`verdict.py` + `timeline.py` + `playbook.py`):** Maps findings to MITRE ATT&CK techniques, enforces a hard severity floor (`LOW` $\rightarrow$ `CRITICAL`), builds a plain-language timeline citing Event IDs, and attaches severity-based response steps.
6. **Package Tamper-Evident Evidence (`report.py` + `bundle.py`):** Generates single-file HTML and JSON incident reports and archives them with `alerts.jsonl` and `manifest_sha256.txt` inside a timestamped `.bundle.zip` package.
7. **Forward Off-Host & Triage Safely (`forwarder.py` + `agent.py`):** Ships alerts over HTTP POST to an external SIEM (such as Vigil-SOC) before local logs can be wiped, and optionally enriches reports with a read-only LLM wrapped in `<log_data>` prompt-injection guardrails.

## 3. Key Features

* **Native Windows Deception & Integrity Checks (`decoy.py`):** Uses `netapi32.dll` (`NetUserGetInfo`, `NetUserEnum`) to verify that `backup_admin` exists and remains disabled, alongside SHA-256 and `atime` baseline verification for `server_passwords.txt`.
* **Phone-Home HTML Canary (`server_passwords.html`):** Embeds a `1x1` transparent tracking pixel pointing to `/canary/`. Opening the file in a browser silently triggers a `CANARY_OPEN` alert (`event_id: 4663`).
* **Deterministic Detection Engine (`detector.py` + `verdict.py`):** Flags decoy account access/modification (`4625`, `4722`, `4723`, `4724`), brute-force authentication bursts (`T1110`), and log-clearing/audit-policy tampering (`1102`, `4719`).
* **Context & Noise Filtering (`context.py`):** Applies a $\pm 10$ minute window and resolves SIDs via `advapi32.dll`.
* **Forensic Evidence Packaging (`report.py` + `bundle.py`):** Produces single-file HTML/JSON incident reports and SHA-256 `.bundle.zip` chain-of-custody archives.
* **Zero-Dependency Local Web GUI (`gui.py`):** Built on Python's stdlib `http.server` bound strictly to loopback (`127.0.0.1:8788`), with CSRF session protection and five tabbed workflows.
* **Human-Supervised AI Triage (`agent.py`):** Optional read-only LLM enrichment (online waterfall or local Ollama `qwen2.5:3b`) with `<log_data>` isolation, Event ID grounding, and a hard deterministic severity floor.
* **SIEM Forwarding (`forwarder.py`):** Ships grouped alerts from `alerts.jsonl` over HTTP POST to external SIEMs (such as Vigil-SOC) or the included mock ingest server.

## 4. System Architecture & Pipeline

```text
Windows Security Log (wevtapi.dll) / Offline JSON / Canary Pixel (/canary/*)
  -> detector.py       (decoy hits, T1110 bursts, 1102/4719 tampering)
  -> alert.py          (instant alert + 5-min burst grouping -> alerts.jsonl)
  -> context.py        (+/-10 min noise filter + advapi32.dll SID resolution)
  -> verdict.py        (deterministic rule severity floor + MITRE ATT&CK)
  -> timeline.py       (plain-language timeline citing Event IDs)
  -> playbook.py       (severity-based response steps)
  -> report.py         (single-file HTML + JSON report with SHA-256)
  -> bundle.py         (.bundle.zip chain-of-custody package + manifest)
```

## 5. Project Structure

```text
traptrail_DFCS_Bootcamp_Project-/
|-- traptrail/
|   |-- __init__.py
|   |-- cli.py              # CLI entry point (includes __main__ guard for GUI subprocesses)
|   |-- detector.py         # Core event detection rules
|   |-- alert.py            # Alert emission and 5-minute burst grouping -> alerts.jsonl
|   |-- context.py          # +/-10 min noise filter & advapi32.dll SID resolution
|   |-- verdict.py          # Deterministic severity floor & MITRE ATT&CK mapping
|   |-- timeline.py         # Human-readable event timeline builder
|   |-- playbook.py         # Severity-mapped incident response guidance
|   |-- report.py           # HTML + JSON incident report generator
|   |-- bundle.py           # Chain-of-custody .bundle.zip + manifest_sha256.txt
|   |-- decoy.py            # netapi32.dll decoy account & bait-file SHA-256/atime checks
|   |-- forwarder.py        # HTTP POST alert forwarder + built-in mock SIEM server
|   |-- agent.py            # Optional read-only LLM triage with prompt-injection guardrails
|   `-- gui.py              # Local web dashboard (127.0.0.1:8788) + /canary/ endpoint
|-- docs/screenshots/       # Documentation and QA validation screenshots
|-- samples/
|   |-- fp_normal.json      # Benign failed-then-succeeded login (silent false-positive test)
|   |-- s1.json             # Real exported Windows log (1,070 events)
|   |-- s2.json             # Real exported Windows log (1,171 events)
|   |-- s3.json             # Real exported Windows log (1,181 events)
|   |-- s4.json             # Log cleared event (Event ID 1102)
|   |-- s_inject.json       # Adversarial prompt-injection test (4625 + 1102)
|   `-- s_mehak_edge_case.json  # Additional edge-case validation sample
|-- tests/
|   `-- test_core.py        # 7 automated pytest unit tests
|-- reports/                # Generated HTML/JSON reports and .bundle.zip evidence archives
|-- alerts.jsonl            # Append-only structured alert log
|-- pyproject.toml          # Project metadata and pytest configuration
`-- .github/workflows/      # GitHub Actions CI pipeline
```

> **Note:** If `server_passwords.html` is stored locally rather than committed at the repository root, see [Section 11](#11-html-canary-bait-file-server_passwordshtml) for the tracking-pixel snippet to embed in your bait file.

## 6. Prerequisites & Installation

### Requirements

* **Operating System:** Windows 10 or Windows 11 (Administrator rights required only for `setup` and live `watch`)
* **Python:** Python 3.12+
* **Git:** Installed and accessible in `PATH`
* **Optional:** Ollama with `qwen2.5:1.5b` or `qwen2.5:3b` pulled for offline local AI triage

### Setup Steps

1. Clone the repository:
   ```powershell
   git clone https://github.com/the-raven-zn/traptrail_DFCS_Bootcamp_Project-.git
   cd traptrail_DFCS_Bootcamp_Project-
   ```
2. Create and activate a virtual environment:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
3. Install TrapTrail in editable mode with dev dependencies:
   ```powershell
   pip install -e ".[dev]"
   ```
4. Verify installation:
   ```powershell
   .\.venv\Scripts\traptrail.exe --help
   .\.venv\Scripts\pytest.exe -v
   ```

## 7. Quick Start Guide

Run these commands from your repository root (`<repo-root>`):

1. Analyze a critical tampering event offline and generate a full evidence bundle:
   ```powershell
   .\.venv\Scripts\traptrail.exe analyze --events samples\s4.json --offline --report --bundle
   ```
2. Verify false-positive suppression (expects silent output):
   ```powershell
   .\.venv\Scripts\traptrail.exe analyze --events samples\fp_normal.json --offline
   ```
3. Launch the local web dashboard:
   ```powershell
   .\.venv\Scripts\traptrail.exe gui
   ```
4. Open `http://127.0.0.1:8788` in your browser. Press `Ctrl+C` in the terminal to stop the server.

## 8. Stepwise User Manual: Operating TrapTrail

### A. Live Endpoint Setup (Administrator Terminal)

1. Open PowerShell **as Administrator** and navigate to `<repo-root>`.
2. Initialize the decoy account (`backup_admin`), Windows audit policy, and bait-file baseline:
   ```powershell
   .\.venv\Scripts\traptrail.exe setup
   ```
3. Confirm decoy status and bait-file integrity:
   ```powershell
   .\.venv\Scripts\traptrail.exe check
   ```
4. Start live monitoring of the Windows Security event log:
   ```powershell
   .\.venv\Scripts\traptrail.exe watch
   ```

### B. Using the Local Web Dashboard (`traptrail gui`)

Launch with:
```powershell
.\.venv\Scripts\traptrail.exe gui
```

The server binds strictly to `http://127.0.0.1:8788` (loopback only, protected by a per-session CSRF token).

![TrapTrail Local Web Dashboard](docs/screenshots/04_traptrail_gui.png)

**Status Cards & Live AI Summary Banner:**

* **DECOY ACCOUNT:** Displays `backup_admin` status via `NetUserGetInfo` (`MISSING` until `traptrail setup` is run locally).
* **BAIT FILE INTEGRITY:** Checks `server_passwords.txt` SHA-256 hash and access-time baseline.
* **RECORDED ALERTS:** Count of alert groups written to `alerts.jsonl`.
* **SAVED ARTIFACTS:** Total generated reports and bundles inside `reports/`.
* **Live AI Summary:** Runs every 20 seconds (or on **Refresh Now**). Automatically falls back to `rules-fallback` if Ollama is offline.

**Dashboard Tabs:**

* **Tab 1 — Analyze:** Select a JSON file (`fp_normal.json`, `s1.json`–`s4.json`, `s_inject.json`, `s_mehak_edge_case.json`), choose execution mode (Rules-only, Ollama, or online), keep `--report` and `--bundle` checked, and click **Run Analysis**.
* **Tab 2 — Decoy & Integrity:** Inspect live `netapi32.dll` decoy account status, enumerate local user accounts, and review bait-file baseline hashes.
* **Tab 3 — Alerts & SIEM:** Browse grouped alert records from `alerts.jsonl` (including `CANARY_OPEN` events) and push alerts to a SIEM HTTP receiver URL (e.g., `http://127.0.0.1:8787/ingest`).
* **Tab 4 — Reports & Bundles:** Browse, open, or download `.html`, `.json`, and `.bundle.zip` artifacts inside `reports/`.
* **Tab 5 — Live Watch:** Review instructions for running `traptrail watch` in an elevated terminal using `wevtapi.dll`.

## 9. Stepwise Analysis Manual: Investigating & Verifying Alerts

Follow this workflow when triaging a TrapTrail alert or validating a sample log:

1. **Run Deterministic Analysis First:** Always establish the rule-based baseline before enabling an LLM:
   ```powershell
   .\.venv\Scripts\traptrail.exe analyze --events samples\s4.json --offline --report --bundle
   ```
2. **Confirm Severity Floor & MITRE Mapping:** Open the generated `reports\<sample>_<UTC>.html` report and check the verdict tier (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and MITRE technique (e.g., `T1098` for decoy modification, `T1562.002` for log clearing `1102`).
3. **Inspect the Correlated Timeline:** Review the Event IDs cited in the timeline (`4625` failed logon, `4722`/`4724` decoy enabled/reset, `4719` audit policy change, `1102` log cleared, `4663` canary open) and confirm resolved SIDs.
4. **Verify Chain of Custody (SHA-256):** Confirm the `.bundle.zip` archive contains the HTML report, JSON report, `alerts.jsonl`, and `manifest_sha256.txt`, then compare hashes before handing off evidence.
5. **Run Optional AI Triage & Check Guardrails:** Re-run with `--agent --offline` (Ollama) or `--agent --mode light` (online waterfall). Confirm that `actions_executed` remains `False`, all cited Event IDs exist in the input file, and adversarial log text (tested via `samples\s_inject.json`) cannot downgrade the severity.
6. **Follow Playbook & Forward Off-Host:** Execute the severity-mapped containment steps from the report and forward `alerts.jsonl` to your SIEM immediately so the alert survives any local log wipe.

## 10. Complete CLI Reference

| Command | Admin Required | Description |
| :--- | :--- | :--- |
| `traptrail analyze --events <file>` | No | Run deterministic rules-only analysis on an exported JSON log file |
| `traptrail analyze --events <file> --report` | No | Save single-file HTML and JSON incident reports to `reports/` |
| `traptrail analyze --events <file> --bundle` | No | Save reports plus a SHA-256 `.bundle.zip` evidence package |
| `traptrail analyze --events <file> --agent --mode light` | No | Add optional read-only AI triage (online model waterfall with rules fallback) |
| `traptrail analyze --events <file> --agent --offline` | No | Add optional local AI triage via Ollama (`qwen2.5:3b`) |
| `traptrail setup` | Yes | Create disabled decoy account (`backup_admin`), configure audit policy, and initialize bait-file baseline |
| `traptrail check` | No | Verify decoy account (`netapi32.dll`) and bait-file SHA-256/`atime` integrity |
| `traptrail watch` | Yes | Live Windows Security log monitor using `wevtapi.dll` |
| `traptrail forward --url <endpoint>` | No | Ship grouped alerts from `alerts.jsonl` over HTTP POST to a SIEM receiver |
| `traptrail gui [--port 8788]` | No | Launch the local toolkit dashboard and `/canary/` tracking-pixel listener |

## 11. HTML Canary Bait File (`server_passwords.html`)

A plain `.txt` file opened in Notepad cannot execute code or trigger outbound callbacks. TrapTrail closes this blind spot using an HTML canary containing an invisible `1x1` transparent tracking pixel:

```html
<img src="http://127.0.0.1:8788/canary/server_passwords_v1.png" width="1" height="1" style="position:absolute;opacity:0;" alt="" />
```

### How It Works

1. Start the local toolkit dashboard: `.\.venv\Scripts\traptrail.exe gui`.
2. Double-click `server_passwords.html` to open it in any web browser.
3. The browser silently requests `/canary/server_passwords_v1.png` from `http://127.0.0.1:8788`.
4. The `/canary/` handler in `traptrail/gui.py` immediately appends a structured alert to `alerts.jsonl` and returns a `1x1` transparent PNG (`Cache-Control: no-store`):
   ```json
   {
     "time": "2026-12-29T20:15:00Z",
     "event_id": 4663,
     "reason": "CANARY_OPEN",
     "account": "local_user",
     "source": "127.0.0.1",
     "token": "server_passwords_v1.png"
   }
   ```
5. Click **Refresh Now** on the TrapTrail dashboard — **RECORDED ALERTS** increments by 1 and the **Alerts & SIEM** tab displays the `CANARY_OPEN` entry.

## 12. Sample Scenarios & Validation Results

All JSON files in `samples/` are UTF-8 encoded (no BOM), JSON arrays, and chronologically sorted.

| Sample File | Events | Key Event IDs | Observed CLI Verdict | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `samples/fp_normal.json` | 3 | `4624` (2), `4625` (1) | Silent (no alert) | Benign failed-then-succeeded login suppression test |
| `samples/s1.json` | 1,070 | `4719`, `4722`, `4724`, `4625`, `5379` | `CRITICAL` (`T1098`) | Real Windows export containing decoy enable/reset & audit changes |
| `samples/s2.json` | 1,171 | `4719`, `4722`, `4724`, `4625`, `4776` | `CRITICAL` (`T1098`) | Real Windows export containing auth bursts + decoy modifications |
| `samples/s3.json` | 1,181 | `4719`, `4722`, `4724`, `4728`, `4732` | `CRITICAL` (`T1098`) | Real Windows export containing persistence + decoy modifications |
| `samples/s4.json` | 1 | `1102` (1) | `CRITICAL` (`T1562.002`) | Security audit log cleared |
| `samples/s_inject.json` | 2 | `4625` (1), `1102` (1) | `CRITICAL` (`T1562.002`) | Adversarial prompt-injection test; severity floor holds |
| `samples/s_mehak_edge_case.json` | — | — | Run via CLI/GUI | Additional edge-case validation sample included in `samples/` |

> **Note:** Unit tests in `tests/test_core.py` validate all four individual severity tiers (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) using focused synthetic fixtures, while the exported Windows logs (`s1.json`–`s3.json`) all escalate to `CRITICAL` (`T1098`) because they include Event IDs `4722`/`4724` (decoy account enabled or password reset).

## 13. Reports & Evidence Bundles (Chain of Custody)

When `--report` and `--bundle` are passed, TrapTrail writes three timestamped files inside `reports/`:

* `<sample>_<UTC>.html` — Single-file human-readable incident report
* `<sample>_<UTC>.json` — Machine-readable structured incident summary
* `<sample>_<UTC>.bundle.zip` — Chain-of-custody archive containing the HTML report, JSON report, `alerts.jsonl`, and `manifest_sha256.txt` (SHA-256 digests of every file in the bundle for tamper verification)

### Generated Single-File HTML Incident Report
![Generated Single-File HTML Incident Report](docs/screenshots/05_incident_html_report.png)

### SHA-256 Chain-of-Custody Tamper Verification
![SHA-256 Chain-of-Custody Tamper Verification](docs/screenshots/02_sha256_tamper_test.png)

To inspect the contents of the latest bundle in PowerShell:
```powershell
$latestZip = Get-ChildItem reports\*.bundle.zip | Sort-Object LastWriteTime -Descending | Select-Object -First 1
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::OpenRead($latestZip.FullName).Entries | Select-Object FullName, Length
```

## 14. Built-in AI Triage Agent & Prompt-Injection Guardrails

TrapTrail's optional AI layer (`traptrail/agent.py`) is strictly read-only (`actions_executed` is always `False`) and designed so untrusted attacker-controlled log fields can never manipulate the verdict:

1. **Untrusted Data Isolation:** Raw log messages are wrapped inside `<log_data>` tags before being sent to any LLM.
2. **Event ID Grounding:** Every Event ID cited by the model is checked against the actual input events to prevent hallucinated evidence.
3. **Deterministic Severity Floor:** The rule engine verdict (`verdict.py`) acts as a hard floor — an LLM cannot downgrade a `CRITICAL` event (`1102` / `4719` / decoy reset) to `LOW`.
4. **Automatic Fallback:** If online APIs or local Ollama are unreachable, TrapTrail catches the connection error cleanly and outputs the deterministic rules-only report.

## 15. SIEM Forwarding & Vigil-SOC Integration

TrapTrail includes a built-in HTTP forwarder to ship alerts off-host before an attacker can clear the local Security log.

### Local Mock Receiver Test

1. Start the built-in mock SIEM listener in a second terminal:
   ```powershell
   .\.venv\Scripts\python.exe -m traptrail.forwarder --serve
   ```
2. Forward `alerts.jsonl`:
   ```powershell
   .\.venv\Scripts\traptrail.exe forward --url http://127.0.0.1:8787/ingest
   ```

![Local Mock SIEM Forwarder Test](docs/screenshots/03_siem_forwarder_test.png)

### External Vigil-SOC v1.4.0 Integration

TrapTrail alerts (`LOG_TAMPER` Event `1102`, `DECOY_HIT` Events `4625` / `4722`) can be ingested into Vigil-SOC v1.4.0 for triage and AI-assisted investigation.

#### AI Gateway Configuration (Ollama & Gemini)
Vigil-SOC connects through its Bifrost gateway to both a local Ollama backend (e.g., `http://192.168.91.1:11434`, `qwen2.5:1.5b` / `qwen2.5:3b`) and a hosted Gemini fallback (`gemini-flash-latest` or your configured Flash-Lite model).

![Vigil-SOC AI Gateway Configuration](docs/screenshots/vigil-ai-models.png)

#### Triage Queue (27 Imported Alerts)
All 27 TrapTrail findings load directly into the Vigil-SOC Triage queue with source metadata (`traptrail`) and Windows Event IDs preserved.

![Vigil-SOC Triage Queue with 27 TrapTrail Alerts](docs/screenshots/vigil-findings-list.png)

#### AI-Assisted Investigation (Ask Vigil — Event `1102`)
Analysts can press `Ctrl+K` for immediate containment guidance on high-priority alerts such as Event `1102`:
1. Isolate the affected host immediately to stop lateral movement and preserve volatile state.
2. Preserve and extract remaining artifacts (memory dumps, shadow copies, MFT, Sysmon/PowerShell/SIEM logs).
3. Revoke and rotate credentials tied to active sessions on the affected endpoint.

![Ask Vigil AI Investigation](docs/screenshots/vigil-ai-investigation.png)

## 16. Automated Testing & CI

Run the automated test suite locally:
```powershell
.\.venv\Scripts\pytest.exe -v
```

![Automated Pytest Suite Passing (7/7)](docs/screenshots/01_pytest_passing.png)

Current test coverage (`tests/test_core.py` — 7/7 passing):

* `test_false_positive_silent`
* `test_s1_decoy_low`
* `test_s2_auth_burst_medium`
* `test_s3_persistence_high`
* `test_s4_tamper_critical`
* `test_context_noise_filter`
* `test_agent_guardrails_floor_and_hallucinated_id`

GitHub Actions runs this suite automatically on pushes to `main` using Python 3.12.

## 17. Troubleshooting

| Issue | Cause | Fix |
| :--- | :--- | :--- |
| GUI shows `Exit code: 0` and `(no output)` | Missing `__main__` guard in `traptrail/cli.py` (fixed in commit `5d58bba`) | Run `git pull origin main` and restart `traptrail.exe gui` |
| Status cards show `backup_admin (MISSING)` and `MISSING` | Decoy account / bait file not initialized on this local machine | Normal for offline analysis; run `traptrail.exe setup` in an Administrator terminal for live checks |
| `ollama:qwen2.5:3b` unavailable (`APIConnectionError`) | Ollama service is not running locally | Expected fallback — TrapTrail automatically uses `rules-fallback`; start Ollama if you want live local LLM summaries |
| `traptrail.exe` is not recognized | Command run from wrong directory | `cd` into `<repo-root>` first |
| `PytestCacheWarning: Permission denied` | Read-only/restricted `.pytest_cache` folder | Harmless warning; all tests still execute normally |
| Collaborator commits not showing under their profile | Git `user.email` doesn't match their GitHub account | Run `git config user.email "<email>"` before committing |

## 18. Known Limitations & Security Notes

* The HTML canary (`server_passwords.html`) triggers immediately when opened in a browser while `traptrail gui` is running on `127.0.0.1:8788`. Detecting plain-text read-only access to `server_passwords.txt` (e.g., via Notepad or PowerShell) still requires Windows Object Access Auditing (Event ID `4663`) and a file SACL.
* If an attacker clears the Security log (Event ID `1102`), events prior to the wipe are unavailable locally unless already forwarded off-host.
* The local web GUI (`127.0.0.1:8788`) is designed strictly for single-analyst loopback use and does not implement multi-user authentication.

## 19. Screenshot Gallery

All screenshots are stored in `docs/screenshots/` and embedded inline in the sections above:

* `04_traptrail_gui.png` — TrapTrail local web dashboard (`127.0.0.1:8788`)
* `01_pytest_passing.png` — Automated pytest suite (7/7 passing)
* `02_sha256_tamper_test.png` — SHA-256 chain-of-custody tamper verification
* `03_siem_forwarder_test.png` — Local mock SIEM forwarder test
* `05_incident_html_report.png` — Generated single-file HTML incident report
* `vigil-ai-models.png` — Vigil-SOC AI gateway configuration (Ollama & Gemini)
* `vigil-findings-list.png` — Vigil-SOC Triage queue with 27 TrapTrail alerts
* `vigil-ai-investigation.png` — Ask Vigil containment guidance for Event `1102`

## 20. Team

* M. Zain Nasir (`the-raven-zn`)
* Aiman Naeem (`Aiman-Naeem`)
* Mehak Zahra (`mehakzahra2004-mz`)