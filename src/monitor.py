"""Live monitoring: what the agent is doing right now, without a human
in the loop.

Two channels, both read-only except for the stop action:

1. **Status file** — ``state/status.json`` is rewritten after every step
   (current phase, items seen/filed/skipped, last error, run id, pid,
   uptime). ``scout.py status`` prints it. No server needed.
2. **Loopback HTTP endpoint** — while a run is live, a tiny server on
   ``127.0.0.1:<SCOUT_MONITOR_PORT>`` (default 8765) serves:

   - ``GET /status`` — the same status JSON.
   - ``GET /trace`` — the last 50 trace records of the current run.
   - ``POST /stop`` — engages the kill switch (the only write action).

   Loopback only, no auth needed because it never leaves the machine and
   exposes no secrets. Nothing here can file, send, or spend anything.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .trace import utcnow_iso


class StatusBoard:
    """In-memory run state, mirrored to ``state/status.json``."""

    def __init__(self, status_file: Path, run_id: str):
        self.status_file = Path(status_file)
        self.status_file.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._state: dict[str, Any] = {
            "run_id": run_id,
            "phase": "starting",
            "started_at": utcnow_iso(),
            "updated_at": utcnow_iso(),
            "pid": None,
            "mode": None,
            "items_seen": 0,
            "items_filed": 0,
            "items_blocked": 0,
            "items_skipped": 0,
            "sources_ok": 0,
            "sources_failed": 0,
            "current_source": None,
            "current_item": None,
            "last_error": None,
            "stop_requested": False,
            "trace_file": None,
        }

    def update(self, **fields: Any) -> dict[str, Any]:
        with self._lock:
            self._state.update(fields)
            self._state["updated_at"] = utcnow_iso()
            snapshot = dict(self._state)
        try:
            self.status_file.write_text(
                json.dumps(snapshot, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        except OSError:
            pass  # status is best-effort; the trace is the record of truth
        return snapshot

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._state)


def read_status(status_file: Path) -> dict[str, Any] | None:
    """Read the last written status file, if any."""
    try:
        return json.loads(Path(status_file).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


class _Handler(BaseHTTPRequestHandler):
    board: StatusBoard  # set on the server instance
    trace_path: Path | None
    on_stop: Any  # callable[[str], None]

    def log_message(self, *args):  # noqa: ANN002, ANN202
        pass  # keep stdout for the run log, not HTTP noise

    def _json(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        if self.path in ("/", "/status"):
            self._json(self.server.board.snapshot())
        elif self.path == "/trace":
            records = []
            trace_path = self.server.trace_path
            if trace_path and Path(trace_path).exists():
                lines = Path(trace_path).read_text(encoding="utf-8").splitlines()
                for line in lines[-50:]:
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
            self._json({"run_id": self.server.board.snapshot().get("run_id"), "records": records})
        else:
            self._json({"error": "not found"}, status=404)

    def do_POST(self):  # noqa: N802
        if self.path == "/stop":
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            reason = "monitor POST /stop"
            try:
                reason = json.loads(body).get("reason", reason) if body else reason
            except json.JSONDecodeError:
                pass
            self.server.on_stop(str(reason))
            self._json({"ok": True, "stop_requested": True})
        else:
            self._json({"error": "not found"}, status=404)


class MonitorServer:
    """Threaded loopback HTTP server for live monitoring."""

    def __init__(self, host: str, port: int, board: StatusBoard, trace_path: Path, on_stop):
        self._server = ThreadingHTTPServer((host, port), _Handler)
        self._server.board = board  # type: ignore[attr-defined]
        self._server.trace_path = trace_path  # type: ignore[attr-defined]
        self._server.on_stop = on_stop  # type: ignore[attr-defined]
        self._server.daemon_threads = True
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="monitor", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread:
            self._thread.join(timeout=2)


def uptime_seconds(started_at: str) -> float:
    try:
        start = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
    except ValueError:
        return 0.0
    return (datetime.now(timezone.utc) - start).total_seconds()
