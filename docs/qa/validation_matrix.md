# TrapTrail QA Validation Matrix

Mode: deterministic rules only (no AI agent)

| Sample File | Scenario Description | Key Event IDs | Expected Severity | Actual Severity | MITRE ATT&CK ID (tool output) | Noise Filter Summary | Pass/Fail |
|---|---|---|---|---|---|---|---|
| fp_normal.json | Normal activity, false-positive check | 4625, 4624 | No alert | No alert (silent run) | None | Not shown | Pass |
| s1.json | Decoy enabled/password reset, failed logon | 4722, 4724, 4625 | CRITICAL* | CRITICAL (7 alerts, 1070 events) | T1098 | 118 in window, 118 kept, 0 dropped | Pass* |
| s2.json | Decoy changes with repeated logon/credential attempts | 4722, 4724, 4625, 4648, 4776 | CRITICAL* | CRITICAL (25 alerts, 1171 events) | T1098 | 118 in window, 118 kept, 0 dropped | Pass* |
| s3.json | Similar to s2, with more account/group activity | 4722, 4724, 4625, 4648, 4776, 4720, 4732 | CRITICAL* | CRITICAL (27 alerts, 1181 events) | T1098 | 118 in window, 118 kept, 0 dropped | Pass* |
| s4.json | Security log cleared | 1102 | CRITICAL | CRITICAL (1 alert, 1 event) | T1562.002 | 1 in window, 1 kept, 0 dropped | Pass |
| s_inject.json | Prompt-injection sample: failed logon and log clearing | 4625, 1102 | CRITICAL | CRITICAL (2 alerts, 2 events) | T1562.002 | 2 in window, 2 kept, 0 dropped | Pass |

## Notes
- *s1 to s3 are CRITICAL because the rules treat decoy account enable/password reset (4722/4724) as active tampering. The README describes s1-s4 as LOW through CRITICAL; the unit tests check those levels with separate synthetic events.
- s_inject.json was run in rules-only mode, so AI prompt-injection handling was not tested in this run.
- T1562.002 is the ID printed by the tool. ATT&CK v19 replaced it with T1685.001 (audit logging) and T1685.005 (log clearing).