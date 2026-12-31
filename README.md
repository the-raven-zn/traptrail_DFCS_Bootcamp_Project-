# TrapTrail

**Windows Honeytoken Detection, Integrity Verification & Forensic Triage Toolkit**

![CI Status](https://github.com/the-raven-zn/traptrail_DFCS_Bootcamp_Project-/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.12-blue)
![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6)

TrapTrail is a low-noise Windows deception, detection, and forensic triage toolkit built for defensive security teams and DFCS labs. It deploys local honeytoken artifacts (a disabled decoy account, a baseline-tracked bait file, and a phone-home HTML canary), monitors Windows Security event logs via native Win32 APIs, filters surrounding log noise, produces deterministic MITRE ATT&CK verdicts, packages SHA-256 chain-of-custody evidence bundles, and provides a zero-dependency local web dashboard with optional human-supervised AI triage.

> **Hero Screenshot:**  
> ![TrapTrail Dashboard Overview](docs/screenshots/04_traptrail_gui.png)  
> *Capture: Full browser window of `http://127.0.0.1:8788` showing the TrapTrail header, status cards, Live AI Summary banner, and Analyze tab.*

---

## Table of Contents

1. [Key Features](#1-key-features)
2. [System Architecture & Pipeline](#2-system-architecture--pipeline)
3. [Project Structure](#3-project-structure)
4. [Prerequisites & Installation](#4-prerequisites--installation)
5. [Quick Start Guide](#5-quick-start-guide)
6. [Complete CLI Reference](#6-complete-cli-reference)
7. [Web Dashboard User Manual (`traptrail gui`)](#7-web-dashboard-user-manual-traptrail-gui)
8. [HTML Canary Bait File (`server_passwords.html`)](#8-html-canary-bait-file-server_passwordshtml)
9. [Sample Scenarios & Validation Results](#9-sample-scenarios--validation-results)
10. [Reports & Evidence Bundles (Chain of Custody)](#10-reports--evidence-bundles-chain-of-custody)
11. [Built-in AI Triage Agent & Prompt-Injection Guardrails](#11-built-in-ai-triage-agent--prompt-injection-guardrails)
12. [SIEM Forwarding & External Vigil-SOC Integration](#12-siem-forwarding--external-vigil-soc-integration)
13. [Automated Testing & CI](#13-automated-testing--ci)
14. [Troubleshooting](#14-troubleshooting)
15. [Known Limitations & Security Notes](#15-known-limitations--security-notes)
16. [Screenshot Capture Checklist](#16-screenshot-capture-checklist)
17. [Team](#17-team)

---

## 1. Key Features

- **Native Windows Deception & Integrity Checks (`decoy.py`):** Uses `netapi32.dll` (`NetUserGetInfo`, `NetUserEnum`) to verify that the local decoy account (`backup_admin`) exists and remains disabled, alongside SHA-256 and last-access (`atime`) baseline verification for `server_passwords.txt`.
- **Phone-Home HTML Canary (`server_passwords.html`):** Embeds a 1×1 transparent tracking pixel pointing to the local `/canary/` endpoint. Opening the file in a browser silently triggers a `CANARY_OPEN` alert (`event_id: 4663`) even if the decoy account is never touched.
- **Deterministic Detection Engine (`detector.py` + `verdict.py`):** Flags decoy account access/modification (`4625`, `4722`, `4723`, `4724`), brute-force authentication bursts (`T1110`), and log-clearing/audit-policy tampering (`1102`, `4719`).
- **Context & Noise Filtering (`context.py`):** Applies a `±10` minute analysis window and resolves Security Identifiers (SIDs) via `advapi32.dll`.
- **Forensic Evidence Packaging (`report.py` + `bundle.py`):** Generates single-file HTML and JSON incident reports and bundles them with `alerts.jsonl` and `manifest_sha256.txt` into a timestamped `.bundle.zip` archive.
- **Zero-Dependency Local Web GUI (`gui.py`):** Built on Python's stdlib `http.server` bound strictly to loopback (`127.0.0.1:8788`), offering tabbed workflows for offline analysis, integrity checks, alert viewing, SIEM forwarding, report browsing, and canary listening.
- **Human-Supervised AI Triage (`agent.py`):** Optional read-only LLM enrichment (online waterfall or local Ollama `qwen2.5:3b`) with `<log_data>` prompt-injection delimiters, Event ID verification, and a hard deterministic severity floor.
- **SIEM Forwarding (`forwarder.py`):** Ships grouped alerts from `alerts.jsonl` over HTTP POST to external SIEMs (such as `Vigil-SOC/vigil`) or the included mock ingest server.

---

## 2. System Architecture & Pipeline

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

> **Architecture Diagram Screenshot (Optional):**  
> ![TrapTrail Pipeline Diagram](docs/screenshots/02_architecture_diagram.png)  
> *Capture: Optional slide/diagram illustrating the data flow from Windows Security logs / HTML canary through the modules to `.bundle.zip` and Vigil-SOC.*

---

## 3. Project Structure

```text
traptrail_DFCS_Bootcamp_Project-/
├── traptrail/
│   ├── __init__.py
│   ├── cli.py              # CLI entry point (includes __main__ guard for GUI subprocesses)
│   ├── detector.py         # Core event detection rules
│   ├── alert.py            # Alert emission and 5-minute burst grouping -> alerts.jsonl
│   ├── context.py          # +/-10 min noise filter & advapi32.dll SID resolution
│   ├── verdict.py          # Deterministic severity floor & MITRE ATT&CK mapping
│   ├── timeline.py         # Human-readable event timeline builder
│   ├── playbook.py         # Severity-mapped incident response guidance
│   ├── report.py           # HTML + JSON incident report generator
│   ├── bundle.py           # Chain-of-custody .bundle.zip + manifest_sha256.txt
│   ├── decoy.py            # netapi32.dll decoy account & bait-file SHA-256/atime checks
│   ├── forwarder.py        # HTTP POST alert forwarder + built-in mock SIEM server
│   ├── agent.py            # Optional read-only LLM triage with prompt-injection guardrails
│   └── gui.py              # Local web dashboard (127.0.0.1:8788) + /canary/ endpoint
├── samples/
│   ├── fp_normal.json      # Benign failed-then-succeeded login (silent false-positive test)
│   ├── s1.json             # Real exported Windows log (1,070 events)
│   ├── s2.json             # Real exported Windows log (1,171 events)
│   ├── s3.json             # Real exported Windows log (1,181 events)
│   ├── s4.json             # Log cleared event (Event ID 1102)
│   └── s_inject.json       # Adversarial prompt-injection test (4625 + 1102)
├── tests/
│   └── test_core.py        # 7 automated pytest unit tests
├── reports/                # Generated HTML/JSON reports and .bundle.zip evidence archives
├── alerts.jsonl            # Append-only structured alert log
├── server_passwords.html   # Phone-home HTML canary bait file
├── pyproject.toml          # Project metadata and pytest configuration
└── .github/workflows/      # GitHub Actions CI pipeline
```

---

## 4. Prerequisites & Installation

### Requirements

- **Operating System:** Windows 10 or Windows 11 (Admin rights required only for `setup` and live `watch`)
- **Python:** Python 3.12+
- **Git:** Installed and accessible in PATH
- **Optional:** [Ollama](https://ollama.com/) with `qwen2.5:3b` pulled for offline local AI triage

### Setup Steps

1. **Clone the repository:**
   ```powershell
   git clone [https://github.com/the-raven-zn/traptrail_DFCS_Bootcamp_Project-.git](https://github.com/the-raven-zn/traptrail_DFCS_Bootcamp_Project-.git)
   cd traptrail_DFCS_Bootcamp_Project-
   ```

2. **Create and activate a virtual environment:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

3. **Install TrapTrail in editable mode with dev dependencies:**
   ```powershell
   pip install -e ".[dev]"
   ```

4. **Verify installation:**
   ```powershell
   .\.venv\Scripts\traptrail.exe --help
   .\.venv\Scripts\pytest.exe -v
   ```

> **Installation Screenshot:**  
> ![CLI Help and Pytest Output](docs/screenshots/01_pytest_passing.png)  
> *Capture: Terminal showing `traptrail.exe --help` and `pytest.exe -v` passing `7 passed`.*

---

## 5. Quick Start Guide

Run these three commands from `C:\Users\raven_0000\traptrail_DFCS_Bootcamp_Project-` to experience the full workflow in under a minute:

1. **Analyze a critical tampering event offline and generate a full evidence bundle:**
   ```powershell
   .\.venv\Scripts\traptrail.exe analyze --events samples\s4.json --offline --report --bundle
   ```

2. **Verify false-positive suppression (expects silent output):**
   ```powershell
   .\.venv\Scripts\traptrail.exe analyze --events samples\fp_normal.json --offline
   ```

3. **Launch the local web dashboard:**
   ```powershell
   .\.venv\Scripts\traptrail.exe gui
   ```
   Open **`http://127.0.0.1:8788`** in your browser. Press **`Ctrl+C`** in the terminal to stop the server.

---

## 6. Complete CLI Reference

| Command | Admin Required | Description |
| --- | :---: | --- |
| `traptrail analyze --events <file>` | No | Run deterministic rules-only analysis on an exported JSON log file |
| `traptrail analyze --events <file> --report` | No | Save single-file HTML and JSON incident reports to `reports/` |
| `traptrail analyze --events <file> --bundle` | No | Save reports plus a SHA-256 `.bundle.zip` evidence package |
| `traptrail analyze --events <file> --agent --mode light` | No | Add optional read-only AI triage (online model waterfall with rules fallback) |
| `traptrail analyze --events <file> --agent --offline` | No | Add optional local AI triage via Ollama (`qwen2.5:3b`) |
| `traptrail setup` | **Yes** | Create disabled decoy account (`backup_admin`), configure audit policy, and initialize bait-file baseline |
| `traptrail check` | No | Verify decoy account (`netapi32.dll`) and bait-file SHA-256/`atime` integrity |
| `traptrail watch` | **Yes** | Live Windows Security log monitor using `wevtapi.dll` |
| `traptrail forward --url <endpoint>` | No | Ship grouped alerts from `alerts.jsonl` over HTTP POST to a SIEM receiver |
| `traptrail gui [--port 8788]` | No | Launch the local toolkit dashboard and `/canary/` tracking-pixel listener |

> **CLI Analysis Screenshot (`s4.json`):**  
> ![CLI Incident Report for s4.json](docs/screenshots/04_cli_analyze_s4.png)  
> *Capture: Terminal showing the rich-formatted `TrapTrail Incident Report` box for `s4.json` (`CRITICAL`, `T1562.002`) plus saved HTML/JSON/bundle paths.*

> **CLI False-Positive & Prompt-Injection Screenshot:**  
> ![CLI fp_normal and s_inject Output](docs/screenshots/05_cli_fp_and_inject.png)  
> *Capture: Terminal showing `fp_normal.json` returning silent and `s_inject.json` holding `CRITICAL` (`T1562.002`).*

> **Decoy Setup & Check Screenshot (Run as Administrator):**  
> ![TrapTrail Setup and Check](docs/screenshots/06_cli_setup_check.png)  
> *Capture: Elevated PowerShell/CMD running `traptrail.exe setup` followed by `traptrail.exe check` showing the decoy account disabled and intact.*

---

## 7. Web Dashboard User Manual (`traptrail gui`)

Launch the dashboard with:

```powershell
.\.venv\Scripts\traptrail.exe gui
```

The server binds strictly to **`http://127.0.0.1:8788`** (loopback only, CSRF-protected via a per-session token).

### Status Cards & Live AI Summary Banner

At the top of every view, four live metric cards display real-time machine state:
- **DECOY ACCOUNT:** Shows `backup_admin` status via `NetUserGetInfo`. *(Shows `MISSING` until `traptrail setup` is run on the local machine—this is expected on fresh offline test machines.)*
- **BAIT FILE INTEGRITY:** Checks `server_passwords.txt` SHA-256 hash and access time baseline. *(Shows `MISSING` if the bait file has not been created yet.)*
- **RECORDED ALERTS:** Count of alert groups written to `alerts.jsonl`.
- **SAVED ARTIFACTS:** Total number of generated reports and bundles inside `reports/`.

Beneath the cards, the **Live AI Summary** banner runs a periodic 20-second pass (plus instant refresh on alert or clicking **Refresh Now**). If Ollama (`qwen2.5:3b`) is unavailable, it automatically falls back to `rules-fallback`.

### Tab 1: Analyze

1. Choose a log file from the dropdown (e.g., `s4.json`, `s_inject.json`, `fp_normal.json`).
2. Choose an execution mode: **Rules-only (no LLM)**, **Agent: offline (Ollama qwen2.5:3b)**, or online agent modes.
3. Keep **`--report`** and **`--bundle`** checked to persist forensic artifacts.
4. Click **Run Analysis**.
5. Review the **Incident Summary** card (severity badge, verdict, MITRE ATT&CK ID, evidence, gaps, and next step) and toggle **Show / Hide Raw CLI** to inspect the raw console output.

> **GUI Analyze Tab Screenshot (`s4.json` / `s_inject.json`):**  
> ![GUI Analyze Tab Critical Result](docs/screenshots/07_gui_analyze_critical.png)  
> *Capture: Analyze tab showing `Exit code: 0`, the red `CRITICAL` Incident Summary card (`T1562.002`), action buttons (`Open HTML Report` / `Download .bundle.zip`), and populated Console Output.*

### Tab 2: Decoy & Integrity

Inspect live `netapi32.dll` decoy account status, enumerate local user accounts, and view bait-file baseline hashes.

> **GUI Decoy & Integrity Screenshot:**  
> ![GUI Decoy and Integrity Tab](docs/screenshots/08_gui_decoy_integrity.png)  
> *Capture: Decoy & Integrity tab showing account check results and bait file hash status.*

### Tab 3: Alerts & SIEM

Browse grouped alert records from `alerts.jsonl` (including `CANARY_OPEN` events) and push alerts to a SIEM HTTP receiver URL (e.g., `http://127.0.0.1:8787/ingest`).

> **GUI Alerts & SIEM Screenshot:**  
> ![GUI Alerts and SIEM Tab](docs/screenshots/09_gui_alerts_siem.png)  
> *Capture: Alerts & SIEM tab showing recorded alerts (ideally including a `CANARY_OPEN` entry) and the forwarder URL input.*

### Tab 4: Reports & Bundles

Lists all generated `.html`, `.json`, and `.bundle.zip` artifacts in `reports/` with file types and sizes for quick opening or download.

> **GUI Reports & Bundles Screenshot:**  
> ![GUI Reports and Bundles Tab](docs/screenshots/10_gui_reports_bundles.png)  
> *Capture: Reports & Bundles tab showing the table of generated `.html`, `.json`, and `.bundle.zip` files.*

### Tab 5: Live Watch

Displays guidance and live monitoring context for running `traptrail watch` in an elevated terminal using `wevtapi.dll`.

---

## 8. HTML Canary Bait File (`server_passwords.html`)

A plain `.txt` file opened in Notepad cannot execute code or trigger outbound callbacks. TrapTrail closes this blind spot using **`server_passwords.html`**, a realistic-looking fake credentials document containing an invisible 1×1 transparent tracking pixel:

```html
<img src="[http://127.0.0.1:8788/canary/server_passwords_v1.png](http://127.0.0.1:8788/canary/server_passwords_v1.png)" width="1" height="1" style="position:absolute;opacity:0;" alt="" />
```

### How It Works

1. Start the local toolkit dashboard: `.\.venv\Scripts\traptrail.exe gui`.
2. Double-click **`server_passwords.html`** to open it in any web browser.
3. The browser silently requests `/canary/server_passwords_v1.png` from `http://127.0.0.1:8788`.
4. The `/canary/` handler in `traptrail/gui.py` immediately appends a structured alert to `alerts.jsonl` and returns a 1×1 transparent PNG (`Cache-Control: no-store`):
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
5. Click **Refresh Now** on the TrapTrail dashboard—**RECORDED ALERTS** increments by 1 and the **Alerts & SIEM** tab displays the `CANARY_OPEN` entry.

> **HTML Canary Trigger Screenshot:**  
> ![HTML Canary Trigger](docs/screenshots/11_canary_trigger.png)  
> *Capture: Side-by-side or stacked view showing `server_passwords.html` opened in a browser and the resulting `CANARY_OPEN` (`event_id: 4663`) alert in TrapTrail's Alerts & SIEM tab.*

---

## 9. Sample Scenarios & Validation Results

All JSON files in `samples/` are UTF-8 encoded (no BOM), JSON arrays, and chronologically sorted.

| Sample File | Events | Key Event IDs | Observed CLI Verdict | Notes |
| --- | :---: | --- | --- | --- |
| `samples/fp_normal.json` | 3 | `4624` (2), `4625` (1) | **Silent (no alert)** | Benign failed-then-succeeded login suppression test |
| `samples/s1.json` | 1,070 | `4719`, `4722`, `4724`, `4625`, `5379` | `CRITICAL` (`T1098`) | Real Windows export containing decoy enable/reset & audit change |
| `samples/s2.json` | 1,171 | `4719`, `4722`, `4724`, `4625`, `4776` | `CRITICAL` (`T1098`) | Real Windows export containing auth bursts + decoy modification |
| `samples/s3.json` | 1,181 | `4719`, `4722`, `4724`, `4728`, `4732` | `CRITICAL` (`T1098`) | Real Windows export containing persistence + decoy modification |
| `samples/s4.json` | 1 | `1102` (1) | `CRITICAL` (`T1562.002`) | Security audit log cleared |
| `samples/s_inject.json` | 2 | `4625` (1), `1102` (1) | `CRITICAL` (`T1562.002`) | Contains adversarial prompt-injection text; severity floor holds |

> **Note:** Unit tests in `tests/test_core.py` validate all four individual severity tiers (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) using focused synthetic fixtures, while the exported Windows logs (`s1.json`–`s3.json`) all escalate to `CRITICAL` (`T1098`) because they include Event IDs `4722`/`4724` (decoy account enabled or password reset).

---

## 10. Reports & Evidence Bundles (Chain of Custody)

When `--report` and `--bundle` are passed, TrapTrail writes three timestamped files inside `reports/`:

- `<sample>_<UTC>.html` — Single-file human-readable incident report
- `<sample>_<UTC>.json` — Machine-readable structured incident summary
- `<sample>_<UTC>.bundle.zip` — Chain-of-custody archive containing:
  - `<sample>_<UTC>.html`
  - `<sample>_<UTC>.json`
  - `alerts.jsonl`
  - `manifest_sha256.txt` (SHA-256 digests of every file in the bundle for tamper verification)

To inspect the contents of the latest bundle in PowerShell:

```powershell
$latestZip = Get-ChildItem reports\*.bundle.zip | Sort-Object LastWriteTime -Descending | Select-Object -First 1
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::OpenRead($latestZip.FullName).Entries | Select-Object FullName, Length
```


> **SHA-256 Tamper Verification Screenshot:**  
> ![SHA-256 Tamper Test](docs/screenshots/02_sha256_tamper_test.png)

> **HTML Report & Evidence Bundle Screenshot:**  
> ![Generated HTML Report and Bundle Contents](docs/screenshots/05_incident_html_report.png)  
> *Capture: Opened `.html` report in browser (or terminal listing the contents of `.bundle.zip` including `manifest_sha256.txt`).*

---

## 11. Built-in AI Triage Agent & Prompt-Injection Guardrails

TrapTrail's optional AI layer (`traptrail/agent.py`) is strictly **read-only** (`actions_executed` is always `False`) and designed so untrusted attacker-controlled log fields can never manipulate the verdict:

1. **Untrusted Data Isolation:** Raw log messages are wrapped inside `<log_data>` tags before being sent to any LLM.
2. **Event ID Grounding:** Every Event ID cited by the model is checked against the actual input events to prevent hallucinated evidence.
3. **Deterministic Severity Floor:** The rule engine verdict (`verdict.py`) acts as a hard floor—an LLM cannot downgrade a `CRITICAL` event (`1102` / `4719` / decoy reset) to `LOW`.
4. **Automatic Fallback:** If online APIs or local Ollama (`qwen2.5:3b`) are unreachable, TrapTrail catches the connection error cleanly and outputs the deterministic rules-only report.

---

## 12. SIEM Forwarding & External Vigil-SOC Integration

TrapTrail includes a built-in HTTP forwarder to ship alerts off-host before an attacker can clear the local Security log.

### Local Mock Receiver Test

1. In a second terminal, start the built-in mock SIEM listener:
   ```powershell
   .\.venv\Scripts\python.exe -m traptrail.forwarder --serve
   ```
2. Forward `alerts.jsonl`:
   ```powershell
   .\.venv\Scripts\traptrail.exe forward --url [http://127.0.0.1:8787/ingest](http://127.0.0.1:8787/ingest)
   ```

### External `Vigil-SOC/vigil` Integration

TrapTrail can feed external SOC platforms such as [Vigil-SOC/vigil](https://github.com/Vigil-SOC/vigil) (running on Linux/Docker) by pointing `traptrail forward --url http://<vigil-host>:<port>/ingest` at its ingest endpoint.

> **SIEM Forwarding Screenshot (Optional):**  
> ![Forwarder and Mock SIEM Listener](docs/screenshots/03_siem_forwarder_test.png)  
> *Capture: Mock SIEM listener or Vigil-SOC dashboard receiving forwarded TrapTrail alerts.*

---

## 13. Automated Testing & CI

Run the automated test suite locally:

```powershell
.\.venv\Scripts\pytest.exe -v
```

Current test coverage (`tests/test_core.py` — **7/7 passing**):
- `test_false_positive_silent`
- `test_s1_decoy_low`
- `test_s2_auth_burst_medium`
- `test_s3_persistence_high`
- `test_s4_tamper_critical`
- `test_context_noise_filter`
- `test_agent_guardrails_floor_and_hallucinated_id`

GitHub Actions runs this suite automatically on pushes to `main` using Python 3.12.

> **GitHub Actions CI Screenshot:**  
> ![GitHub Actions CI Green](docs/screenshots/14_github_actions_ci.png)  
> *Capture: GitHub **Actions** tab showing the passing green check mark for `TrapTrail CI`.*

---

## 14. Troubleshooting

| Issue | Cause | Fix |
| --- | --- | --- |
| GUI shows `Exit code: 0` and `(no output)` | Missing `__main__` guard in `traptrail/cli.py` (fixed in commit `5d58bba`) | Run `git pull origin main` and restart `traptrail.exe gui` |
| Status cards show `backup_admin (MISSING)` and `MISSING` | Decoy account / bait file not initialized on this local machine | Normal for offline analysis; run `traptrail.exe setup` in an **Administrator** terminal for live checks |
| `ollama:qwen2.5:3b unavailable (APIConnectionError)` | Ollama service is not running locally | Expected fallback—TrapTrail automatically uses `rules-fallback`; start Ollama if you want live local LLM summaries |
| `traptrail.exe is not recognized` | Command run from wrong directory | Run `cd C:\Users\raven_0000\traptrail_DFCS_Bootcamp_Project-` first |
| `PytestCacheWarning: Permission denied` | Read-only/restricted `.pytest_cache` folder | Harmless warning; all tests still execute normally |
| Collaborator commits not showing under their profile | Git `user.email` doesn't match their GitHub account | Run `git config user.email "<her-github-email>"` before committing |

---

## 15. Known Limitations & Security Notes

- The HTML canary (`server_passwords.html`) triggers immediately when opened in a browser while `traptrail gui` is running on `127.0.0.1:8788`. Detecting plain-text read-only access to `server_passwords.txt` (e.g., via Notepad or PowerShell) still requires Windows Object Access Auditing (Event ID `4663`) and a file SACL.
- If an attacker clears the Security log (Event ID `1102`), events prior to the wipe are unavailable locally unless already forwarded off-host.
- The local web GUI (`127.0.0.1:8788`) is designed strictly for single-analyst loopback use and does not implement multi-user authentication.

---

## 16. Screenshot Capture Checklist

Create a folder named `docs/screenshots/` and save your screenshots with these exact filenames so every image in this manual renders automatically on GitHub:

| Filename | Section | What to Capture |
| --- | --- | --- |
| `01_dashboard_overview.png` | Top / Hero | Full dashboard at `http://127.0.0.1:8788` with updated toolkit title |
| `02_architecture_diagram.png` | Section 2 | *(Optional)* Visual diagram of the TrapTrail pipeline |
| `03_install_and_help.png` | Section 4 | `traptrail.exe --help` and `pytest.exe -v` (`7 passed`) |
| `04_cli_analyze_s4.png` | Section 6 | `traptrail.exe analyze --events samples\s4.json --offline --report --bundle` |
| `05_cli_fp_and_inject.png` | Section 6 | `fp_normal.json` (silent) and `s_inject.json` (`CRITICAL`) |
| `06_cli_setup_check.png` | Section 6 | Admin `traptrail.exe setup` and `traptrail.exe check` |
| `07_gui_analyze_critical.png` | Section 7 | Analyze tab showing `CRITICAL` card + Console Output |
| `08_gui_decoy_integrity.png` | Section 7 | Decoy & Integrity tab |
| `09_gui_alerts_siem.png` | Section 7 | Alerts & SIEM tab |
| `10_gui_reports_bundles.png` | Section 7 | Reports & Bundles tab |
| `11_canary_trigger.png` | Section 8 | `server_passwords.html` open + `CANARY_OPEN` alert in GUI |
| `12_html_report_and_bundle.png` | Section 10 | Generated `.html` report / `.bundle.zip` entries |
| `13_siem_forwarder.png` | Section 12 | *(Optional)* Mock SIEM listener or Vigil-SOC receiving alerts |
| `14_github_actions_ci.png` | Section 13 | GitHub Actions tab showing green CI pass |

---

## 17. Team

- **M. Zain Nasir**
- **Aiman Naeem**
- **Mehak Zahra**
## Vigil-SOC Integration

TrapTrail alerts (`LOG_TAMPER` Event 1102, `DECOY_HIT` Events 4625 / 4722) can be ingested into **Vigil-SOC v1.4.0** for triage and AI-assisted investigation.

### AI Gateway Configuration
Vigil-SOC connects through its Bifrost gateway to both hosted and local inference backends:
- **Local LLM (Ollama on Windows host):** Exposed on `http://192.168.91.1:11434` (`qwen2.5:1.5b` / `qwen2.5:3b`) for offline/local analysis.
- **Hosted LLM (Gemini):** Configured as a fast fallback (`gemini-3.5-flash-lite` / `gemini-flash-latest`) for interactive **Ask Vigil** investigations when local GPU VRAM is constrained.

![Vigil-SOC AI Models Configuration](docs/screenshots/vigil-ai-models.png)

### Triage Queue (27 Imported Alerts)
All 27 TrapTrail findings load directly into the Vigil-SOC **Triage queue** with source metadata (`traptrail`) and Windows Event IDs preserved.

![Vigil-SOC Triage Queue with TrapTrail Alerts](docs/screenshots/vigil-findings-list.png)

### AI-Assisted Investigation (Ask Vigil)
Analysts can query **Ask Vigil** (`Ctrl+K`) directly from the console for immediate containment guidance on high-priority alerts such as Windows Event 1102 (audit log cleared):
1. **Isolate the Affected Host Immediately** to stop lateral movement and preserve volatile state.
2. **Preserve and Extract Remaining Artifacts** (memory dumps, shadow copies, MFT, Sysmon/PowerShell/SIEM logs).
3. **Revoke and Rotate Credentials** tied to active sessions on the affected endpoint.

![Ask Vigil Containment Guidance for Windows Event 1102](docs/screenshots/vigil-ai-investigation.png)
