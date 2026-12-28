STEPS = {
    "LOW": [
        "Confirm the decoy account (backup_admin) still exists and remains disabled.",
        "Record the timestamp, source workstation/IP, and target account.",
        "Export the Security log slice (wevtutil epl Security evidence.evtx) and hash it with SHA-256.",
    ],
    "MEDIUM": [
        "Check for other 4625/4624/4776 events from the same source IP or workstation.",
        "Look for password-spraying or auth-burst activity targeting other accounts.",
        "Temporarily block or rate-limit the source if it is remote.",
    ],
    "HIGH": [
        "List all newly created local accounts (4720) and group membership changes (4732).",
        "Disable or remove any unauthorized accounts and revert unexpected Administrator additions.",
        "Reset credentials for accounts used on this endpoint and escalate to the SOC lead.",
    ],
    "CRITICAL": [
        "Preserve remaining Security logs immediately before any further tampering occurs.",
        "Isolate the host from the network to prevent lateral movement.",
        "Escalate immediately as an active intrusion and verify audit policy integrity (auditpol).",
    ],
}

def get_playbook(severity: str) -> list[str]:
    order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    idx = order.index(severity) if severity in order else 0
    steps = []
    for level in order[: idx + 1]:
        steps.extend(STEPS[level])
    return steps