\# TrapTrail — MITRE ATT\&CK Mapping



| Event ID | Windows Event Description | MITRE ATT\&CK Technique | Tactic | Immediate SOC Triage Action |

| :--- | :--- | :--- | :--- | :--- |

| \*\*4625\*\* | Failed login attempt | T1110 (Brute Force) / T1078 (Valid Accounts) | Credential Access / Initial Access | Check the source IP, targeted username (is it a decoy?), and number of failed attempts; block the source if there are too many attempts in a short time. |

| \*\*4648\*\* | Login attempt using explicit credentials | T1078 (Valid Accounts) / T1021 (Remote Services) | Lateral Movement / Privilege Escalation | Check which process started the login and which computer it was trying to access; confirm whether it was an approved admin tool or reused credentials. |

| \*\*4776\*\* | NTLM credential check (by the DC or local machine) | T1110 (Brute Force) / T1078 (Valid Accounts) | Credential Access / Initial Access | Check the status code and workstation name; compare with 4625 events to look for password spraying or attempts to access decoy accounts. |

| \*\*4720\*\* | A user account was created | T1136.001 (Create Account: Local Account) / T1136.002 (Create Account: Domain Account) | Persistence | Check which account created it and the new username; disable the account if it was not approved and check for any group changes made afterwards. |

| \*\*4722\*\* | A user account was enabled | T1098 (Account Manipulation) / T1078 (Valid Accounts) | Persistence / Privilege Escalation | Check whether a disabled or decoy account was enabled on purpose; secure the account if the action was not approved. |

| \*\*4723\*\* | An attempt was made to change an account's password | T1098 (Account Manipulation) | Persistence | Check which user started the change and which account was targeted; confirm that the password change was requested and look for signs of account misuse. |

| \*\*4724\*\* | An attempt was made to reset an account's password | T1098 (Account Manipulation) | Persistence | Check the admin or caller account; confirm with the account owner and change the credentials if the reset was unexpected. |

| \*\*4732\*\* | A member was added to a security-enabled local group | T1098.007 (Account Manipulation: Additional Local or Domain Groups) | Persistence / Privilege Escalation | Check which group was changed (e.g., Administrators); remove the user if the change was not approved and check for signs of access to other systems. |

| \*\*1102\*\* | The audit log was cleared | T1685.005 (Disable or Modify Tools: Clear Windows Event Logs) | Defense Impairment | Treat as \*\*CRITICAL\*\*; check whether it was approved, otherwise isolate the host, save the remaining evidence and hashes, and investigate earlier events. |

| \*\*4719\*\* | System audit policy was changed | T1685.001 (Disable or Modify Tools: Disable or Modify Windows Event Log) | Defense Impairment | Check which audit setting was changed and who changed it; restore it if the change was not approved and investigate possible log tampering. |



