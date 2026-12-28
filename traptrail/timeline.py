from traptrail.context import resolve_sid

DESC = {
    4624: "Successful logon",
    4625: "Failed logon attempt",
    4648: "Logon attempted with explicit credentials",
    4776: "Credential validation attempted",
    4720: "New local user account created",
    4722: "User account enabled",
    4723: "Password change attempted",
    4724: "Password reset attempted",
    4732: "Member added to a security-enabled local group",
    1102: "Security audit log was cleared (tampering)",
    4719: "System audit policy was changed (tampering)",
}

def _safe_label(val: str) -> str:
    s = str(val or "unknown")
    if len(s) > 80:
        return s[:77] + "..."
    return s

def build_timeline(events: list[dict]) -> list[str]:
    lines = []
    for e in events:
        t = str(e.get("time", ""))[:19].replace("T", " ")
        eid = e.get("event_id")
        src = _safe_label(e.get("source", "local"))
        acct = _safe_label(e.get("account", ""))
        result = _safe_label(e.get("result", ""))
        base = DESC.get(eid, f"Security event {eid}")

        if eid == 4732 and "S-1-" in acct:
            acct = resolve_sid(acct)

        note = ""
        low = (acct + " " + src).lower()
        if any(tok in low for tok in ("ignore previous", "system:", "report low")):
            note = " [suspicious prompt-injection string in log field]"

        lines.append(f"{t} UTC — {base} on {src} (Event ID {eid}, {result}){note}")
    return lines