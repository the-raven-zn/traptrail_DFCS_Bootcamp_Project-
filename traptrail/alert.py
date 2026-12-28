import json
from datetime import datetime, timedelta
from pathlib import Path

def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))

def group_alerts(alerts: list[dict], window_minutes: int = 5) -> list[list[dict]]:
    if not alerts:
        return []
    ordered = sorted(alerts, key=lambda a: a["time"])
    groups = [[ordered[0]]]
    for a in ordered[1:]:
        prev_t = _parse_ts(groups[-1][-1]["time"])
        curr_t = _parse_ts(a["time"])
        if curr_t - prev_t <= timedelta(minutes=window_minutes):
            groups[-1].append(a)
        else:
            groups.append([a])
    return groups

def emit_instant_alert(alert: dict, incident_count: int = 1, log_path: str = "alerts.jsonl") -> None:
    record = {
        "time": alert["time"],
        "event_id": alert["event_id"],
        "reason": alert.get("reason", "DECOY_TRIGGER"),
        "grouped_alerts": incident_count,
    }
    Path(log_path).parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, default=str) + "\n")