"""Kill switch: one action stops everything, immediately, mid-run.

Three independent ways to stop a run, all checked before every step and
before every tool call:

1. **File flag** — creating ``state/STOP`` (``scout.py stop``) stops the
   run at the next checkpoint. Works from any shell, no process access
   needed. The file's contents are the reason, if given.
2. **Signal** — SIGINT / SIGTERM set the same in-memory flag. Ctrl-C or
   ``kill <pid>`` stops the loop cleanly instead of dying mid-write.
3. **Monitor endpoint** — ``POST /stop`` on the loopback status server
   (see :mod:`src.monitor`) creates the file flag.

Stopping is always a *clean* stop: the current step finishes its trace
write, a ``kill_switch_engaged`` event is emitted, the run summary is
written, and the process exits 0. Nothing is left half-filed: filing is
a single atomic write, and a stop between items simply means fewer items
are processed.

The flag is consumed at run start: a stale STOP file from an earlier run
does not block a new run unless it was created within the last hour
(operator intent is fresh); otherwise the new run archives it and
continues. ``scout.py stop --now`` is for stopping a run that is live
right now.
"""

from __future__ import annotations

import signal
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

STOP_FILENAME = "STOP"


class KillSwitch:
    """Thread-safe stop flag, fed by the file flag and by OS signals."""

    def __init__(self, state_dir: Path):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.stop_file = self.state_dir / STOP_FILENAME
        self._flag = threading.Event()
        self._reason: str | None = None
        self._installed = False

    # -- queries ---------------------------------------------------------
    def engaged(self) -> bool:
        """True if a stop has been requested by any channel."""
        if self._flag.is_set():
            return True
        if self.stop_file.exists():
            self._flag.set()
            return True
        return False

    @property
    def reason(self) -> str | None:
        if self._reason:
            return self._reason
        if self.stop_file.exists():
            try:
                text = self.stop_file.read_text(encoding="utf-8").strip()
                return text or "stop file present"
            except OSError:
                return "stop file present"
        return None

    def check(self) -> None:
        """Raise :class:`StopRequested` if a stop is engaged.

        Call this before every step and before every tool call.
        """
        if self.engaged():
            raise StopRequested(self.reason or "kill switch engaged")

    # -- triggers --------------------------------------------------------
    def engage(self, reason: str = "operator stop") -> None:
        self._reason = reason
        self._flag.set()
        try:
            self.stop_file.write_text(reason + "\n", encoding="utf-8")
        except OSError:
            pass  # in-memory flag is enough; the file is a convenience

    def arm_signals(self) -> None:
        """Install SIGINT/SIGTERM handlers that engage the switch.

        Only works on the main thread; safe to call elsewhere (no-op).
        """
        if self._installed or threading.current_thread() is not threading.main_thread():
            return

        def _handler(signum, _frame):  # noqa: ANN001, ANN202
            self.engage(f"signal {signum} ({signal.Signals(signum).name})")

        signal.signal(signal.SIGINT, _handler)
        signal.signal(signal.SIGTERM, _handler)
        self._installed = True

    # -- lifecycle -------------------------------------------------------
    def clear_stale_flag(self, max_age: timedelta = timedelta(hours=1)) -> str | None:
        """Archive a STOP file older than ``max_age`` so a new run can start.

        Returns the archived path, or None if there was no stale flag.
        A fresh flag is left in place: it means "do not start".
        """
        if not self.stop_file.exists():
            return None
        mtime = datetime.fromtimestamp(self.stop_file.stat().st_mtime, tz=timezone.utc)
        if datetime.now(timezone.utc) - mtime < max_age:
            return None
        archive = self.state_dir / f"STOP.archived-{mtime.strftime('%Y%m%dT%H%M%SZ')}"
        self.stop_file.rename(archive)
        return str(archive)

    def clear(self) -> None:
        """Remove the flag and reset the in-memory state (operator action)."""
        self._flag.clear()
        self._reason = None
        try:
            self.stop_file.unlink(missing_ok=True)
        except OSError:
            pass


class StopRequested(Exception):
    """Raised by :meth:`KillSwitch.check` when a stop is engaged."""


def request_stop(state_dir: Path, reason: str = "operator stop") -> Path:
    """Create the STOP file flag from outside a running process."""
    state_dir = Path(state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    stop_file = state_dir / STOP_FILENAME
    stop_file.write_text(reason + "\n", encoding="utf-8")
    return stop_file
