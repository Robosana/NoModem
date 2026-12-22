#!/usr/bin/env python3
"""NoModem Sentinel host dashboard.

Reads the JSON lines printed by apps/sentinel and apps/passive_sentinel (stdin by
default), keeps a local JSONL log, and serves a small Rayhunter-like status page.
Standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import threading
import time
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TextIO

LINE_RE = re.compile(r"(?:SENTINEL|PASSIVE)_(OBS|ALERT|STATUS)\s+(\{.*\})")

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NoModem Sentinel</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 0; color: #17202a; background: #f6f8fa; }
  #bar { height: 1.4rem; background: #78909c; transition: background .2s; }
  main { max-width: 1100px; margin: 0 auto; padding: 1.2rem; }
  h1 { font-size: 1.4rem; margin: .4rem 0; }
  #summary { margin-bottom: 1rem; color: #455a64; }
  table { width: 100%; border-collapse: collapse; background: white; margin-bottom: 1.4rem; }
  th, td { text-align: left; padding: .45rem .6rem; border-bottom: 1px solid #e0e0e0;
           font-size: .88rem; vertical-align: top; }
  th { background: #eceff1; }
  .high { color: #b71c1c; font-weight: 700; }
  .low { color: #e65100; font-weight: 700; }
  .informational { color: #546e7a; }
  code { overflow-wrap: anywhere; }
  a { color: #1565c0; }
</style>
</head>
<body>
<div id="bar"></div>
<main>
  <h1>NoModem Sentinel</h1>
  <div id="summary">Waiting for observations…</div>
  <p><a href="/api/log" download="sentinel-log.jsonl">Download JSONL log</a></p>
  <h2>Alerts</h2>
  <table><thead><tr><th>Time</th><th>Severity</th><th>Message</th></tr></thead>
    <tbody id="alerts"></tbody></table>
  <h2>Recent control-plane observations</h2>
  <table><thead><tr><th>Time</th><th>Type</th><th>Details</th></tr></thead>
    <tbody id="observations"></tbody></table>
</main>
<script>
const esc = s => String(s ?? '').replace(/[&<>"]/g, c =>
  ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
function details(o) {
  return ['mode','phase','code','name','plmn','identity','eea','eia','cause','redirect','pci','khz',
      'dl_khz','tac','cell_id','signal_db','snr_db','si_messages','sib_types','local']
    .filter(k => o[k] !== undefined && o[k] !== '' && o[k] !== 255)
    .map(k => `${k}=${o[k]}`).join(' ');
}
async function refresh() {
  const r = await fetch('/api/state', {cache: 'no-store'});
  const s = await r.json();
  const bar = document.getElementById('bar');
  bar.style.background = s.health === 'alert' ? '#c62828' : s.health === 'ok' ? '#2e7d32' : '#78909c';
  document.getElementById('summary').textContent =
    `${s.health === 'alert' ? 'Suspicious event recorded' : s.health === 'ok' ? 'Monitoring; no alerts' :
      'Waiting for the modem'} — ${s.status.mode ? s.status.mode + ': ' : ''}state: ${s.status.state || 'unknown'}, ` +
    `alerts: ${s.alert_count}, last input: ${s.last_seen || 'never'}`;
  const alerts = document.getElementById('alerts');
  alerts.replaceChildren(...s.alerts.slice().reverse().map(a => {
    const tr = document.createElement('tr');
    const sev = a.data.severity || 'unknown';
    tr.innerHTML = `<td>${esc(a.received_at)}</td><td class="${esc(sev)}">${esc(sev)}</td>` +
                   `<td>${esc(a.data.message)}</td>`;
    return tr;
  }));
  const obs = document.getElementById('observations');
  obs.replaceChildren(...s.observations.slice(-30).reverse().map(o => {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td>${esc(o.received_at)}</td><td>${esc(o.data.type)}</td>` +
                   `<td><code>${esc(details(o.data))}</code></td>`;
    return tr;
  }));
}
refresh().catch(console.error);
setInterval(() => refresh().catch(console.error), 1000);
</script>
</body>
</html>
"""


class SentinelState:
    def __init__(self, log_path: str | None = None, history: int = 1000):
        self.lock = threading.Lock()
        self.observations: deque[dict] = deque(maxlen=history)
        self.alerts: deque[dict] = deque(maxlen=history)
        self.status: dict = {"state": "waiting"}
        self.alert_count = 0
        self.last_seen: str | None = None
        self.started = time.time()
        self.log: TextIO | None = None
        if log_path:
            self.log = Path(log_path).open("a", encoding="utf-8", buffering=1)

    def close(self) -> None:
        if self.log:
            self.log.close()
            self.log = None

    def _record(self, kind: str, data: dict) -> dict:
        return {
            "received_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "kind": kind,
            "data": data,
        }

    def ingest_line(self, line: str) -> bool:
        match = LINE_RE.search(line)
        if not match:
            return False
        try:
            data = json.loads(match.group(2))
        except json.JSONDecodeError:
            return False
        if not isinstance(data, dict):
            return False
        kind = match.group(1).lower()
        record = self._record(kind, data)
        with self.lock:
            self.last_seen = record["received_at"]
            if self.log:
                self.log.write(json.dumps(record, separators=(",", ":")) + "\n")
            if kind == "obs":
                self.observations.append(record)
            elif kind == "alert":
                self.alerts.append(record)
                try:
                    severity = int(data.get("severity_id", 0))
                except (TypeError, ValueError):
                    severity = 0
                if severity >= 1:
                    self.alert_count += 1
            else:
                self.status = data
        return True

    def snapshot(self) -> dict:
        with self.lock:
            health = "alert" if self.alert_count else "waiting"
            if not self.alert_count and self.status.get("state") in {
                "started",
                "connecting",
                "monitoring",
                "disconnected",
                "learning",
                "scanning",
                "idle",
            }:
                health = "ok"
            return {
                "health": health,
                "status": self.status,
                "alert_count": self.alert_count,
                "last_seen": self.last_seen,
                "alerts": list(self.alerts),
                "observations": list(self.observations),
            }

    def log_bytes(self) -> bytes:
        with self.lock:
            if self.log:
                self.log.flush()
                return Path(self.log.name).read_bytes()
            records = list(self.observations) + list(self.alerts)
            records.sort(key=lambda record: record["received_at"])
            return "".join(json.dumps(record, separators=(",", ":")) + "\n" for record in records).encode()


def make_handler(state: SentinelState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            pass

        def reply(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path in ("/", "/index.html"):
                self.reply(200, PAGE.encode(), "text/html; charset=utf-8")
            elif self.path == "/api/state":
                body = json.dumps(state.snapshot(), separators=(",", ":")).encode()
                self.reply(200, body, "application/json")
            elif self.path == "/api/log":
                self.reply(200, state.log_bytes(), "application/x-ndjson")
            else:
                self.reply(404, b"not found\n", "text/plain; charset=utf-8")

    return Handler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", nargs="?", type=argparse.FileType("r"), default=sys.stdin,
                        help="serial capture to follow (default: stdin)")
    parser.add_argument("--listen", default="127.0.0.1", help="HTTP listen address")
    parser.add_argument("--port", type=int, default=8080, help="HTTP port")
    parser.add_argument("--log", default="sentinel-log.jsonl", help="JSONL log path")
    parser.add_argument("--no-log", action="store_true", help="do not write a log file")
    args = parser.parse_args(argv)

    state = SentinelState(None if args.no_log else args.log)
    server = ThreadingHTTPServer((args.listen, args.port), make_handler(state))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    print(f"NoModem Sentinel: http://{args.listen}:{args.port} (reading {args.input.name})",
          file=sys.stderr)
    try:
        for line in args.input:
            state.ingest_line(line)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
        state.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())