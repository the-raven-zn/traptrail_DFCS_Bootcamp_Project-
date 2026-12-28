import argparse
import json
from rich.console import Console
from rich.panel import Panel
from traptrail.detector import detect
from traptrail.verdict import evaluate

console = Console()

def cmd_analyze(path: str):
    with open(path, "r", encoding="utf-8-sig") as f:
        data = json.load(f)
    events = data if isinstance(data, list) else [data]
    alerts = detect(events)
    if not alerts:
        console.print("[green]No decoy, burst, or tampering alerts found (silent run).[/green]")
        return

    v = evaluate(events, alerts)
    color = {"LOW": "yellow", "MEDIUM": "dark_orange", "HIGH": "red", "CRITICAL": "bold red"}[v["severity"]]
    body = (
        f"[bold]Severity:[/bold] [{color}]{v['severity']}[/{color}]\n"
        f"[bold]Verdict:[/bold] {v['summary']}\n"
        f"[bold]MITRE ATT&CK:[/bold] {', '.join(v['mitre'])}\n"
        f"[bold]Alerts triggered:[/bold] {len(alerts)} | [bold]Events analyzed:[/bold] {len(events)}\n"
        f"[bold]Evidence:[/bold] {'; '.join(v['evidence'])}\n"
        f"[bold]Could not determine:[/bold] {'; '.join(v['could_not_determine'])}"
    )
    console.print(Panel(body, title="TrapTrail Incident Report", border_style=color))

def main():
    p = argparse.ArgumentParser(prog="traptrail")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="Analyze saved JSON events offline")
    a.add_argument("--events", required=True, help="Path to events JSON file")
    sub.add_parser("setup", help="Create decoy account and audit policy (coming next)")
    sub.add_parser("check", help="Verify decoy integrity (coming next)")
    sub.add_parser("watch", help="Live Security log monitor (coming next)")
    args = p.parse_args()

    if args.cmd == "analyze":
        cmd_analyze(args.events)
    else:
        console.print(f"[cyan]{args.cmd}[/cyan] command will be wired next.")