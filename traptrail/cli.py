import argparse
import json
from rich.console import Console
from rich.panel import Panel
from traptrail.detector import detect
from traptrail.context import collect, resolve_sid
from traptrail.verdict import evaluate
from traptrail.playbook import get_playbook
from traptrail.report import save_reports
from traptrail.agent import run_agent
from traptrail.alert import group_alerts, emit_instant_alert
from traptrail.timeline import build_timeline
from traptrail.decoy import check_decoy as decoy_check, check_bait_integrity, setup_decoy
from traptrail.bundle import create_evidence_bundle
from traptrail.logcollector import watch_security
from traptrail.forwarder import forward_alerts
from traptrail.gui import launch_gui

console = Console()

def _build_tools(events: list[dict]):
    def get_events(event_ids=None, source=None):
        out = events
        if event_ids:
            out = [e for e in out if e["event_id"] in set(event_ids)]
        if source:
            out = [e for e in out if source.lower() in (e.get("source") or "").lower()]
        return out[:30]

    def check_decoy():
        try:
            import win32net
            info = win32net.NetUserGetInfo(None, "backup_admin", 1)
            return {"exists": True, "disabled": bool(info["flags"] & 0x0002)}
        except Exception as ex:
            return {"exists": False, "error": str(ex)}

    def list_local_users():
        try:
            import win32net
            users, _, _ = win32net.NetUserEnum(None, 1)
            return [{"name": u["name"], "disabled": bool(u["flags"] & 0x0002)} for u in users]
        except Exception as ex:
            return [{"error": str(ex)}]

    return {
        "get_events": get_events,
        "lookup_sid": resolve_sid,
        "check_decoy": check_decoy,
        "list_local_users": list_local_users,
    }

def cmd_analyze(path: str, use_agent: bool = False, mode: str = "light", offline: bool = False, write_report: bool = False, bundle: bool = False):
    with open(path, "r", encoding="utf-8-sig") as f:
        data = json.load(f)
    events = data if isinstance(data, list) else [data]
    alerts = detect(events)
    if not alerts:
        console.print("[green]No decoy, burst, or tampering alerts found (silent run).[/green]")
        return

    groups = group_alerts(alerts, window_minutes=5)
    first = groups[0][0]
    emit_instant_alert(first, incident_count=len(groups[0]))
    ctx = collect(events, first["time"], first["trigger"], minutes=10)
    related = ctx["events"]
    v = evaluate(related, alerts)
    playbook = get_playbook(v["severity"])
    timeline = build_timeline(related)

    incident = {
        "alerts": alerts,
        "context": {k: ctx[k] for k in ("total_in_window", "kept_count", "dropped_count")},
        "events": related,
        "verdict": v,
        "grouped_incidents": len(groups),
        "timeline": timeline,
        "playbook": playbook,
    }

    agent_rep = None
    if use_agent:
        if not offline:
            choice = input("Run agent in offline mode only (local Ollama)? [y/N]: ").strip().lower()
            offline = choice in ("y", "yes")
        agent_rep = run_agent(incident, _build_tools(related), mode=mode, offline_only=offline, verbose=True)
        if agent_rep:
            incident["agent"] = agent_rep

    color = {"LOW": "yellow", "MEDIUM": "dark_orange", "HIGH": "red", "CRITICAL": "bold red"}[v["severity"]]
    body = (
        f"[bold]Severity:[/bold] [{color}]{v['severity']}[/{color}]\n"
        f"[bold]Verdict:[/bold] {v['summary']}\n"
        f"[bold]MITRE ATT&CK:[/bold] {', '.join(v['mitre'])}\n"
        f"[bold]Noise filter:[/bold] {ctx['total_in_window']} in window, {ctx['kept_count']} kept, {ctx['dropped_count']} dropped\n"
        f"[bold]Alerts triggered:[/bold] {len(alerts)} | [bold]Events analyzed:[/bold] {len(events)}\n"
        f"[bold]Evidence:[/bold] {'; '.join(v['evidence'])}\n"
        f"[bold]Could not determine:[/bold] {'; '.join(v['could_not_determine'])}\n"
        f"[bold]Next step:[/bold] {playbook[0]}"
    )
    if agent_rep:
        body += f"\n[bold]Vigil SOC ({agent_rep['model_used']}, advisory only):[/bold] {agent_rep.get('summary', '')}"
    console.print(Panel(body, title="TrapTrail Incident Report", border_style=color))

    if write_report or bundle:
        html_p, json_p = save_reports(incident, path)
        console.print(f"[green]Saved reports:[/green] {html_p} | {json_p}")
        if bundle:
            zp = create_evidence_bundle(html_p, json_p)
            console.print(f"[bold green]Evidence bundle:[/bold green] {zp}")

def main():
    p = argparse.ArgumentParser(prog="traptrail")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="Analyze saved JSON events offline")
    a.add_argument("--events", required=True, help="Path to events JSON file")
    a.add_argument("--agent", action="store_true", help="Run optional LLM triage (Gemini -> Ollama -> rules)")
    a.add_argument("--mode", choices=["light", "advanced"], default="light", help="Agent model order: light (default) or advanced")
    a.add_argument("--offline", action="store_true", help="Use only local Ollama (skip Gemini)")
    a.add_argument("--report", action="store_true", help="Save single-file HTML and JSON report to reports/")
    a.add_argument("--bundle", action="store_true", help="Create SHA-256 chain-of-custody zip bundle in reports/")
    sub.add_parser("setup", help="Create decoy account and audit policy (admin)")
    sub.add_parser("check", help="Verify decoy and bait-file integrity (netapi32.dll)")
    sub.add_parser("watch", help="Live Security log monitor (wevtapi.dll)")
    fwd = sub.add_parser("forward", help="Forward alerts.jsonl to a SIEM HTTP endpoint")
    fwd.add_argument("--url", default="http://127.0.0.1:8787/ingest")
    g = sub.add_parser("gui", help="Launch minimal local web dashboard")
    g.add_argument("--port", type=int, default=8788)
    args = p.parse_args()

    if args.cmd == "analyze":
        cmd_analyze(args.events, use_agent=args.agent, mode=args.mode, offline=args.offline, write_report=args.report, bundle=args.bundle)
    elif args.cmd == "check":
        res = decoy_check()
        console.print(f"[bold]Decoy Check:[/bold] {res['account']} -> {res['status']}")
        bait = check_bait_integrity()
        console.print(f"[bold]Bait Integrity:[/bold] {bait['path']} -> {bait['status']}")
    elif args.cmd == "setup":
        res = setup_decoy()
        console.print(f"[bold]Setup done.[/bold] Decoy: {res['account']} | Bait: {res['bait_file']}")
    elif args.cmd == "watch":
        def _live_alert(ev, hit):
            emit_instant_alert(hit, incident_count=1)
            console.print(f"[bold red]ALERT[/bold red] {ev['time']} Event {ev['event_id']} on {ev['account']} ({ev['source']})")
        watch_security(on_alert=_live_alert)
    elif args.cmd == "forward":
        forward_alerts(url=args.url)
    elif args.cmd == "gui":
        launch_gui(port=args.port)
    else:
        console.print(f"[cyan]{args.cmd}[/cyan] command will be wired next.")

if __name__ == "__main__":
    main()
