# TrapTrail

**Windows Honeytoken Detection, Integrity Verification & Forensic Triage Toolkit**

TrapTrail deploys low-noise Windows deception artifacts (a disabled decoy account and a bait credentials file), monitors live Windows Security event logs via native Win32 APIs, enriches alerts with noise filtering and SID resolution, generates SHA-256 chain-of-custody evidence bundles, and optionally forwards alerts to a SIEM or runs human-supervised LLM triage.

---

## Core Architecture

```text
Windows Security Log (wevtapi.dll) / Offline JSON
  -> detector.py       (decoy hits, T1110 bursts, 1102/4719 tampering)
  -> alert.py          (instant alert + 5-min burst grouping -> alerts.jsonl)
  -> context.py        (+/-10 min noise filter + advapi32.dll SID resolution)
  -> verdict.py        (deterministic rule severity floor + MITRE ATT&CK)
  -> timeline.py       (plain-language timeline citing Event IDs)
  -> playbook.py       (severity-based response steps)
  -> report.py         (single-file HTML + JSON report with SHA-256)
  -> bundle.py         (.bundle.zip chain-of-custody package + manifest)
```

- **Integrity & Deception (`decoy.py`):** Uses `netapi32.dll` (`NetUserGetInfo`, `NetUserEnum`) to verify the decoy account (`backup_admin`) remains present and disabled, plus SHA-256 and `atime` baseline checks on `server_passwords.txt`.
- **Optional Forwarder (`forwarder.py`):** Ships grouped alerts from `alerts.jsonl` over HTTP POST to a SIEM ingest endpoint (includes a built-in mock listener).
- **Local Web GUI (`gui.py`):** Zero-dependency dashboard (`http.server`) providing browser access to analysis, integrity checks, `alerts.jsonl`, forwarding, and generated reports.

---

## Commands

| Command | Description |
| --- | --- |
| `traptrail analyze --events samples/s4.json` | Run offline analysis with deterministic rules only |
| `traptrail analyze --events samples/s4.json --report` | Save HTML + JSON incident reports to `reports/` |
| `traptrail analyze --events samples/s4.json --bundle` | Save reports + SHA-256 `.bundle.zip` evidence archive |
| `traptrail analyze --events samples/s4.json --agent --mode light` | Add optional read-only AI triage (Gemini waterfall) |
| `traptrail analyze --events samples/s4.json --agent --offline` | Add optional local AI triage via Ollama (`qwen2.5:3b`) |
| `traptrail setup` | Create disabled decoy account, audit policies & bait baseline (Admin) |
| `traptrail check` | Verify decoy account (`netapi32.dll`) and bait-file SHA-256/`atime` |
| `traptrail watch` | Live Windows Security log monitor via `wevtapi.dll` (Admin) |
| `traptrail forward --url http://127.0.0.1:8787/ingest` | Ship `alerts.jsonl` to an HTTP SIEM receiver |
| `traptrail gui` | Launch local web dashboard at `http://127.0.0.1:8788` |

To run the built-in mock SIEM receiver in a second terminal:

```powershell
python -m traptrail.forwarder --serve
```

---

## Built-in AI Agent vs. External Vigil-SOC Platform

- **Built-in Triage Agent (`traptrail/agent.py`):** Lightweight, read-only Python layer invoked via `--agent`. Wraps untrusted log strings in `<log_data>` tags to resist prompt injection, checks cited Event IDs against the input, and enforces the deterministic rule verdict as a hard severity floor (`actions_executed` is always `False`).
- **External `Vigil-SOC/vigil` Integration (Optional):** TrapTrail is designed to feed full SOC platforms such as [Vigil-SOC/vigil](https://github.com/Vigil-SOC/vigil) via `traptrail forward` (HTTP ingest) or a read-only MCP adapter. Vigil-SOC runs separately (e.g., on Linux/Docker).

---

## Testing

```powershell
pytest -v
```

Includes unit coverage for false-positive suppression (`fp_normal.json`), scenarios `s1`-`s4` (LOW through CRITICAL), context noise filtering, and prompt-injection / severity-floor guardrails (`s_inject.json`).

---

## Known Limitations

- Detecting read-only access to `server_passwords.txt` reliably requires Windows Object Access Auditing (Event ID `4663`) and a file SACL.
- If an attacker clears the Security log (Event ID `1102`), events prior to the wipe are unavailable locally unless already forwarded off-host.
- The local web GUI (`127.0.0.1:8788`) is intended for loopback analyst use only and does not implement multi-user authentication.

---

## Team

- M. Zain Nasir
- Aiman Naeem
- Mehak Zahra