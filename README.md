# TrapTrail — Honeytoken Decoy Account & SOC Triage Framework

TrapTrail is a Windows endpoint honeytoken framework built for the DFCS Bootcamp capstone project. It turns suspicious attempts against a disabled decoy account (`backup_admin`) into correlated timelines, MITRE ATT&CK-tagged verdicts, SHA-256-hashed HTML/JSON incident reports, and optional human-supervised LLM triage (Gemini free-tier waterfall + local Ollama fallback).

## Team
* **M. Zain Nasir** (`the-raven-zn`) — Verdict engine, playbook, HTML/JSON reports, agent waterfall, CI
* **Aiman Naeem** (`Aiman_Naeem`) — Windows 10 VM decoy setup, audit policies, event collection (`s1`–`s4`), demo video
* **Mehak Zahra** — Context correlation, documentation, final report

## Pipeline
Decoy / Security Log -> detector.py -> alert.py (alerts.jsonl, 5-min grouping) -> context.py (+/-10 min noise filter, SID resolution) -> verdict.py (rule floor + MITRE ATT&CK) -> timeline.py -> playbook.py -> report.py (single-file HTML + JSON + SHA-256) -> Optional agent.py (read-only tools)

## Setup
    python -m venv .venv
    .venv\Scripts\Activate.ps1
    pip install pywin32 rich pytest openai
    pip install --no-build-isolation -e .

## Usage
    # Verify decoy account integrity (netapi32.dll)
    traptrail check

    # Rules-only analysis + HTML/JSON report
    traptrail analyze --events samples/s4.json --report

    # Silent false-positive verification
    traptrail analyze --events samples/fp_normal.json

    # Optional agent triage (prompts for offline-only Ollama mode)
    $env:GEMINI_API_KEY = "YOUR_AISTUDIO_KEY"
    traptrail analyze --events samples/s4.json --agent --mode light --report
    traptrail analyze --events samples/s4.json --agent --mode advanced --report

    # Strict offline mode (local Ollama qwen2.5:3b only)
    traptrail analyze --events samples/s4.json --agent --offline --report

    # Run unit tests
    pytest -v

## Agent Guardrails
* Rule severity is a **hard floor** (the LLM can never downgrade it).
* All log fields are wrapped in `<log_data>` tags to mitigate prompt injection.
* Read-only tools only; `actions_executed` is always `False`.
* Hallucinated event IDs are stripped and flagged as `unverified`.
* Graceful fallback: Gemini (`light` or `advanced` waterfall) -> local Ollama -> rules-only report.