"""Background AI Summary Engine for TrapTrail GUI (20s pass + instant event trigger)."""
import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from traptrail.decoy import check_bait_integrity, check_decoy

INTERVAL_SECONDS = 20
POLL_SECONDS = 2
ALERTS_FILE = Path("alerts.jsonl")
REPORTS_DIR = Path("reports")

_lock = threading.Lock()
_started = False
_state = {
    "summary": "Waiting for first summary pass...",
    "model": "pending",
    "trigger": "init",
    "updated_at": None,
    "alert_count": 0,
    "last_event": None,
    "mode": "offline",
}


def _read_alerts() -> list[dict]:
    if not ALERTS_FILE.exists():
        return []
    items = []
    for line in ALERTS_FILE.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            items.append(json.loads(line))
        except Exception:
            pass
    return items


def _latest_report_summary() -> dict:
    if not REPORTS_DIR.exists():
        return {}
    jsons = sorted(REPORTS_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not jsons:
        return {}
    try:
        return json.loads(jsons[0].read_text(encoding="utf-8"))
    except Exception:
        return {}


def _deterministic_summary(alerts: list[dict], decoy: dict, bait: dict, latest: dict) -> str:
    n = len(alerts)
    last = alerts[-1] if alerts else None
    sev = (
        latest.get("verdict", {}).get("severity")
        if isinstance(latest.get("verdict"), dict)
        else latest.get("severity", "NONE")
    )
    if n == 0:
        return (
            f"No alerts recorded in alerts.jsonl. Decoy ({decoy.get('account')}): {decoy.get('status')}. "
            f"Bait integrity: {bait.get('status')}. Latest saved report severity: {sev}."
        )
    return (
        f"{n} alert group(s) recorded; latest event is ID {last.get('event_id')} "
        f"({last.get('reason')}) at {last.get('time')} "
        f"(grouped_alerts={last.get('grouped_alerts', 1)}). "
        f"Decoy status: {decoy.get('status')}. Bait status: {bait.get('status')}. "
        f"Latest report severity: {sev}."
    )


def _generate_with_ai(mode: str, context_text: str) -> tuple[str, str]:
    prompt = (
        "You are a concise SOC triage assistant. Summarize the current TrapTrail host telemetry "
        "in 2-3 short, factual sentences. Highlight the latest logon attempt or tampering event if present, "
        "decoy/bait integrity, and one immediate analyst action. Do not invent Event IDs.\n\n"
        f"<log_data>\n{context_text}\n</log_data>"
    )
    if mode == "offline":
        try:
            import urllib.request
            payload = json.dumps({
                "model": "qwen2.5:3b",
                "prompt": prompt,
                "stream": False,
            }).encode("utf-8")
            req = urllib.request.Request(
                "http://127.0.0.1:11434/api/generate",
                data=payload,
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                text = (data.get("response") or "").strip()
                if text:
                    return text, "ollama:qwen2.5:3b"
        except Exception:
            pass
    elif mode in ("light", "advanced"):
        try:
            import os
            api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
            if api_key:
                from openai import OpenAI
                client = OpenAI(
                    api_key=api_key,
                    base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
                )
                candidates = (
                    ["gemini-flash-lite-latest", "gemini-2.5-flash-lite", "gemini-3.1-flash-lite", "gemini-flash-latest", "gemini-2.5-flash"]
                    if mode == "light"
                    else ["gemini-flash-latest", "gemini-2.5-flash", "gemini-3.5-flash", "gemini-pro-latest", "gemini-2.5-pro"]
                )
                for model_name in candidates:
                    try:
                        resp = client.chat.completions.create(
                            model=model_name,
                            messages=[{"role": "user", "content": prompt}],
                        )
                        text = (resp.choices[0].message.content or "").strip()
                        if text:
                            return text, model_name
                    except Exception:
                        continue
        except Exception:
            pass
    return "", "rules-fallback"


def run_summary_pass(trigger: str = "manual") -> dict:
    with _lock:
        mode = _state["mode"]

    alerts = _read_alerts()
    decoy = check_decoy()
    bait = check_bait_integrity()
    latest = _latest_report_summary()
    last_event = alerts[-1] if alerts else None

    fallback = _deterministic_summary(alerts, decoy, bait, latest)
    context_text = json.dumps({
        "alert_count": len(alerts),
        "recent_alerts": alerts[-5:],
        "decoy": decoy,
        "bait": bait,
        "latest_report_severity": latest.get("verdict", {}).get("severity") if isinstance(latest.get("verdict"), dict) else latest.get("severity"),
    }, indent=2)

    ai_text, model_used = ("", "rules-only") if mode == "rules" else _generate_with_ai(mode, context_text)
    final_text = ai_text if ai_text else fallback

    with _lock:
        _state.update({
            "summary": final_text,
            "model": model_used,
            "trigger": trigger,
            "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "alert_count": len(alerts),
            "last_event": last_event,
        })
        return dict(_state)


def _loop():
    last_count = -1
    last_mtime = 0.0
    last_pass = 0.0

    # Immediate first pass on startup
    run_summary_pass("startup")
    last_pass = time.monotonic()
    last_count = len(_read_alerts())
    last_mtime = ALERTS_FILE.stat().st_mtime if ALERTS_FILE.exists() else 0.0

    while True:
        time.sleep(POLL_SECONDS)
        now = time.monotonic()
        curr_count = len(_read_alerts())
        curr_mtime = ALERTS_FILE.stat().st_mtime if ALERTS_FILE.exists() else 0.0

        # Trigger 1: Immediate update on new alert / logon attempt
        if curr_count != last_count or curr_mtime != last_mtime:
            last_count = curr_count
            last_mtime = curr_mtime
            run_summary_pass("new-logon-event")
            last_pass = now
        # Trigger 2: Scheduled 20-second pass
        elif (now - last_pass) >= INTERVAL_SECONDS:
            run_summary_pass("periodic-20s")
            last_pass = now


def start_background_summary():
    global _started
    if _started:
        return
    _started = True
    t = threading.Thread(target=_loop, name="traptrail-ai-summary", daemon=True)
    t.start()


def get_summary_state() -> dict:
    with _lock:
        return dict(_state)


def set_summary_mode(mode: str) -> dict:
    if mode not in ("rules", "offline", "light", "advanced"):
        mode = "offline"
    with _lock:
        _state["mode"] = mode
    return run_summary_pass("mode-change")