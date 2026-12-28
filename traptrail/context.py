from datetime import datetime, timedelta

ALWAYS_KEEP = {4720, 4722, 4723, 4724, 4732, 1102, 4719}

def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))

def resolve_sid(sid: str) -> str:
    """Resolve a Windows SID via advapi32 (pywin32); returns original SID on failure."""
    try:
        import win32security
        sid_obj = win32security.ConvertStringSidToSid(sid)
        name, domain, _ = win32security.LookupAccountSid(None, sid_obj)
        return f"{domain}\\{name}" if domain else name
    except Exception:
        return sid

def collect(events: list[dict], alert_time: str, trigger: dict, minutes: int = 10) -> dict:
    t0 = _parse_ts(alert_time)
    lo, hi = t0 - timedelta(minutes=minutes), t0 + timedelta(minutes=minutes)

    in_window = [e for e in events if lo <= _parse_ts(e["time"]) <= hi]
    in_window.sort(key=lambda e: e["time"])

    t_src = (trigger.get("source") or "").lower()
    t_logon = trigger.get("logon_id")
    t_proc = (trigger.get("process") or "").lower()

    kept = []
    for e in in_window:
        eid = e["event_id"]
        same_src = t_src and t_src != "local" and (e.get("source") or "").lower() == t_src
        same_logon = t_logon and e.get("logon_id") == t_logon
        same_proc = t_proc and (e.get("process") or "").lower() == t_proc
        if e is trigger or eid in ALWAYS_KEEP or same_src or same_logon or same_proc:
            kept.append(e)

    return {
        "total_in_window": len(in_window),
        "kept_count": len(kept),
        "dropped_count": len(in_window) - len(kept),
        "events": kept,
    }