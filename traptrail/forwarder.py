"""Optional SIEM forwarder: ships alerts.jsonl lines to any HTTP endpoint."""
import json
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

def forward_alerts(log_path: str = "alerts.jsonl", url: str = "http://127.0.0.1:8787/ingest") -> int:
    p = Path(log_path)
    if not p.exists():
        print(f"[forwarder] No file found at {log_path}")
        return 0
    sent = 0
    for line in p.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        req = urllib.request.Request(
            url,
            data=line.encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            if 200 <= resp.status < 300:
                sent += 1
    print(f"[forwarder] Sent {sent} alert(s) to {url}")
    return sent

class _SIEMHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        print(f"[SIEM INGEST] {body}")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"status":"ok"}')

    def log_message(self, _fmt, *_args):
        return

if __name__ == "__main__":
    if "--serve" in sys.argv:
        srv = HTTPServer(("127.0.0.1", 8787), _SIEMHandler)
        print("[SIEM] Listening on http://127.0.0.1:8787/ingest (Ctrl+C to stop)")
        srv.serve_forever()
    else:
        forward_alerts()