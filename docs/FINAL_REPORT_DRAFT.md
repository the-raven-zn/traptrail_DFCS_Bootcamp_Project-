# TrapTrail — Final Report Draft

## 1. Problem Statement & Cybersecurity Value
Traditional security tools (firewalls, IDS/IPS, email gateways) cannot fully prevent credential theft, phishing, or insider threats. If an attacker gets past these security layers, they usually look for local accounts and sensitive files to find ways to gain higher privileges or access other systems.

**TrapTrail** helps detect these threats after an attacker gets inside the system by using simple **honeytoken traps**:
* **Decoy Account (`backup_admin`):** A fake account that looks like an admin account but has no real use. Any login attempt, password change, or account/group change involving this account can indicate suspicious activity or an attack.
* **Decoy File (`server_passwords.txt`):** A fake file placed in a realistic location to attract attackers who may search for sensitive information or try to collect passwords.

Since normal users and automated tasks have no reason to access these decoys, TrapTrail can generate **high-signal, low-noise alerts** to detect attackers early when they try to access other systems or make unauthorized changes. This helps reduce Mean Time to Detect (MTTD).

---

## 2. Sensor vs. SOC Architecture
TrapTrail keeps endpoint monitoring separate from the central SIEM system:

* **TrapTrail (Windows Endpoint Sensor):**
  * Runs directly on Windows using built-in OS APIs (`wevtapi.dll`, `netapi32.dll`, `advapi32.dll`) to monitor Security event logs, account activity, and audit policy changes without needing heavy external agents.
  * Provides a local web dashboard/GUI at **`127.0.0.1:8788`** for alert checking, live summaries, and manual or automatic analysis.
  * Supports offline CLI analysis (`traptrail analyze --events <file>`) and SHA-256 checks to verify that evidence has not been changed.
* **Vigil-SOC (Optional Upstream SIEM Platform):**
  * A central Linux/Docker SIEM setup that collects alerts from multiple sensors.
  * Receives structured JSON alert data from TrapTrail over HTTP using **`traptrail forward --url http://127.0.0.1:8787/ingest`** (tested locally using the mock forwarder listener `python -m traptrail.forwarder --serve`).

---

## 3. AI Safety & Guardrails
To use LLM-based triage safely in a security sensor and avoid automatic actions or prompt-injection attacks, TrapTrail follows these rules:

* **Advisory-Only Output (`actions_executed: False`):** The AI only explains and sorts alerts by priority for human analysts. It does not automatically fix issues, lock accounts, or run shell commands.
* **Prompt-Injection Wrapping (`<log_data>`):** Untrusted log data (such as specially created usernames or message text tested through `s_inject.json`) is placed inside `<log_data>` tags so that attacker-controlled text is treated as data, not instructions.
* **Deterministic Severity Floor:** Important Windows events (such as `1102` Audit Log Cleared and `4719` Audit Policy Changed) keep their fixed severity level, even if the LLM gives a different result.
* **Dual-Trigger Live Summary:** The GUI updates summaries every **20 seconds (`periodic-20s`)** and also immediately when a new logon or alert event occurs (`new-logon-event`). This keeps alerts visible without sending API requests too often.
* **Resilient Model Waterfall:** Triage first tries **`gemini-flash-lite-latest`**. If it is offline or unavailable, it automatically switches to local **Ollama (`qwen2.5:3b`)**. If no AI model is available, it uses **`rules-fallback`**.

---

## 4. Testing & Forensic Proof
Testing results and evidence checks are available in the repository files:

* **QA Validation Matrix (Step 3):** See `docs\qa\validation_matrix.md` for basic unit tests, CLI/GUI testing, and MITRE mapping (`docs\qa\mitre_mapping.md`).
* **SHA-256 Chain-of-Custody & Tamper Proof (Step 4):** See `docs\qa\chain_of_custody_verification.md`. The original sample JSON files had matching baseline hashes. Changing even one whitespace character produced a different SHA-256 hash, showing that any change to the evidence can be detected.
* **SIEM Forwarder Verification:** Tested using `python -m traptrail.forwarder --serve`. A sample JSON payload was saved in `docs\qa\sample_forwarded_payload.json` (`1102` `LOG_TAMPER`, `4625`/`4722` `DECOY_HIT`).
* **Edge-Case Sample (`samples\s_mehak_edge_case.json`):** A background noise burst outside the allowed time window was tested successfully using `traptrail analyze --events samples\s_mehak_edge_case.json`. It returned `No decoy, burst, or tampering alerts found (silent run).`
* **Screenshots (#1–#5):** Add the captured evidence from `docs\screenshots\` (including `03_siem_forwarder_test.png` and GUI/dashboard screenshots). *(Optional: add one Vigil-SOC screenshot from Kali if the upstream stack is running.)*
* **Observed QA Bug:** During GUI testing with `s4.json`, the analysis returned `Exit code: 0` but did not create a new report file. This issue was recorded for the team to review before the final release.

---

## 5. Known Limitations & Future Work
* **Object-Access Auditing for Honeyfiles:** Enable Windows SACLs along with **Event ID `4663`** auditing to properly detect attempts to read or access decoy files like `server_passwords.txt`.
* **Off-Host Real-Time Log Shipping:** Send events to another system in real time so attackers cannot delete all evidence by clearing local logs through **Event ID `1102`**.
* **Sysmon Telemetry Correlation:** Match Security events with Sysmon **Event IDs `1` (Process Create), `3` (Network Connection), and `11` (File Create)** to identify the exact processes involved and possible C2 connections.
* **Authenticated Encrypted Forwarding:** Upgrade `traptrail forward` from plain HTTP loopback to **TLS (HTTPS) with bearer-token authentication** to make it more secure for production use.
* **Signed Evidence Bundles:** Pack exported reports, logs, and SHA-256 manifests into digitally signed archives to improve evidence security and chain of custody.