from datetime import datetime, timedelta

DECOY = "backup_admin"
TRIGGER_IDS = {4625, 4776, 4648, 4722, 4723, 4724}
TAMPER_IDS = {1102, 4719}
BURST_IDS = {4625, 4776}

def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))

def detect(events: list[dict], burst_threshold: int = 5, burst_window_sec: int = 60) -> list[dict]:
    alerts = []
    ordered = sorted(events, key=lambda e: e["time"])
    recent_failures = []

    for e in ordered:
        eid = e["event_id"]
        acct = (e.get("account") or "").lower()
        ts = _parse_ts(e["time"])

        is_decoy = DECOY in acct and eid in TRIGGER_IDS
        is_tamper = eid in TAMPER_IDS
        is_burst = False

        if eid in BURST_IDS:
            recent_failures.append(ts)
            cutoff = ts - timedelta(seconds=burst_window_sec)
            recent_failures = [t for t in recent_failures if t >= cutoff]
            if len(recent_failures) >= burst_threshold:
                is_burst = True

        if is_decoy or is_tamper or is_burst:
            reason = (
                "LOG_TAMPER" if is_tamper else
                "DECOY_AND_BURST" if (is_decoy and is_burst) else
                "DECOY_HIT" if is_decoy else
                "AUTH_BURST_DOS"
            )
            alerts.append({"time": e["time"], "event_id": eid, "reason": reason, "trigger": e})
    return alerts