DECOY = "backup_admin"

def evaluate(related_events: list[dict], alerts: list[dict]) -> dict:
    ids = {e["event_id"] for e in related_events}
    reasons = {a["reason"] for a in alerts}
    evidence = []
    mitre = set()
    gaps = [
        "Initial foothold / how the attacker reached the host",
        "Whether server_passwords.txt was opened (requires object-access auditing 4663)",
    ]

    def has_decoy_mod():
        return any(
            e["event_id"] in {4722, 4723, 4724} and DECOY in (e.get("account") or "").lower()
            for e in related_events
        )

    if 1102 in ids or 4719 in ids or has_decoy_mod():
        severity = "CRITICAL"
        summary = "Active tampering detected. Treat as an intrusion."
        if 1102 in ids or 4719 in ids:
            mitre.add("T1562.002")
            evidence.append("Log clearing or audit policy change (1102/4719)")
        if has_decoy_mod():
            mitre.add("T1098")
            evidence.append("Decoy account enabled or password reset (4722/4723/4724)")
    elif any(a["reason"] in {"DECOY_HIT", "DECOY_AND_BURST"} for a in alerts) and ({4720, 4732} & ids):
        severity = "HIGH"
        summary = "Decoy probing followed by account or group persistence."
        mitre.update(["T1078", "T1098"])
        evidence.append("Decoy attempt accompanied by new account/group change (4720/4732)")
    elif "AUTH_BURST_DOS" in reasons or "DECOY_AND_BURST" in reasons or len(alerts) >= 3:
        severity = "MEDIUM"
        summary = "Repeated failed logons / auth-burst pattern detected."
        mitre.update(["T1078", "T1110"])
        evidence.append(f"{len(alerts)} alert(s) including burst or repeated attempts")
    else:
        severity = "LOW"
        summary = "Isolated decoy attempt; probable curiosity or misconfiguration. Monitor."
        mitre.add("T1078")
        evidence.append(f"{len(alerts)} isolated decoy alert(s)")

    if all((e.get("source") or "").lower() in {"", "local"} for e in related_events):
        gaps.append("No remote source IP recorded")

    return {
        "severity": severity,
        "summary": summary,
        "mitre": sorted(mitre),
        "evidence": evidence,
        "could_not_determine": gaps,
    }