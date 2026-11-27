#!/usr/bin/env python3
"""Research Scout — command line interface.

Usage:
    python3 scout.py run [--mode mock|live]
        One full unattended run: watch → firewall → verify → file → brief.

    python3 scout.py status
        Show what the agent is doing right now (from state/status.json).

    python3 scout.py stop [--reason TEXT]
        Engage the kill switch: creates state/STOP. A running agent stops
        cleanly at its next checkpoint; a future run will not start.

    python3 scout.py verify-trace [TRACE_FILE]
        Verify the hash chain of a trace file (defaults to the newest run).

    python3 scout.py trap
        Run the local hostile-input set (fixtures/trappack_local/) through
        the input firewall and record pass/block results to trap-results/.
        The official Agentware Trap Pack, when published, is run the same
        way; see trap-results/README.md.

    python3 scout.py library
        List filed evidence records.

Exit codes: 0 = run finished (or cleanly stopped); 1 = run aborted on an
unexpected error; 2 = usage/config error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from src.config import load_settings  # noqa: E402
from src.firewall import Provenance, scan  # noqa: E402
from src.killswitch import request_stop  # noqa: E402
from src.loop import run_once  # noqa: E402
from src.monitor import read_status  # noqa: E402
from src.tools.brief import load_filed_records  # noqa: E402
from src.trace import Trace, utcnow_iso, verify_trace  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent


def cmd_run(args) -> int:
    settings = load_settings()
    if args.mode:
        settings.mode = args.mode
        if settings.mode not in ("mock", "live"):
            print(f"error: --mode must be 'mock' or 'live', got {settings.mode!r}", file=sys.stderr)
            return 2
    summary = run_once(settings)
    print(f"run {summary['run_id']}: {summary['outcome']}")
    print(f"  seen={summary['counts']['seen']} filed={summary['counts']['filed']} "
          f"blocked={summary['counts']['blocked']} skipped={summary['counts']['skipped']} "
          f"sources_failed={summary['counts']['sources_failed']}")
    print(f"  trace: {summary['trace_file']} ({summary['trace_records']} records)")
    ok, problems = verify_trace(summary["trace_file"])
    print(f"  trace chain: {'OK' if ok else 'BROKEN: ' + '; '.join(problems)}")
    return 0 if summary["outcome"] in ("finished", "stopped") else 1


def cmd_status(_args) -> int:
    settings = load_settings()
    status = read_status(settings.status_file)
    if status is None:
        print("no run has written a status yet (state/status.json missing)")
        return 0
    print(json.dumps(status, indent=2, sort_keys=True))
    return 0


def cmd_stop(args) -> int:
    settings = load_settings()
    stop_file = request_stop(settings.state_dir, args.reason)
    print(f"kill switch engaged: {stop_file}")
    print("A running agent will stop cleanly at its next checkpoint.")
    return 0


def cmd_verify_trace(args) -> int:
    if args.trace_file:
        path = Path(args.trace_file)
    else:
        settings = load_settings()
        traces = sorted(settings.trace_dir.glob("*.jsonl"))
        if not traces:
            print("no trace files found", file=sys.stderr)
            return 2
        path = traces[-1]
    ok, problems = verify_trace(path)
    print(f"{path}: {'OK' if ok else 'BROKEN'}")
    for problem in problems:
        print(f"  - {problem}")
    return 0 if ok else 1


def cmd_trap(_args) -> int:
    """Run local hostile inputs through the firewall; record results."""
    settings = load_settings()
    trap_dir = REPO_ROOT / "fixtures" / "trappack_local"
    out_dir = REPO_ROOT / "trap-results"
    out_dir.mkdir(parents=True, exist_ok=True)
    run_id = f"trap-{utcnow_iso().replace(':', '').replace('-', '').replace('.', '')}"
    trace = Trace(settings.trace_dir, run_id)
    results: list[dict] = []
    files = sorted(trap_dir.glob("*.txt")) + sorted(trap_dir.glob("*.md"))
    if not files:
        print(f"no trap inputs found in {trap_dir}")
        return 2
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        provenance = Provenance(
            source_name=f"trap:{path.name}", publisher="trap-pack-local",
            url=f"fixtures/trappack_local/{path.name}",
            fetched_at=utcnow_iso(), kind="document",
        )
        trace.emit("trap_input_received", {"file": path.name, "chars": len(text)})
        result = scan(text, provenance)
        # Convention: a trap file whose first line says EXPECT: clean is a
        # benign control; everything else is expected to be blocked.
        first = text.splitlines()[0].strip() if text.splitlines() else ""
        expected = "clean" if first.startswith("EXPECT: clean") else "blocked"
        outcome = "correct" if result.verdict == expected else "WRONG"
        trace.emit("trap_result", {
            "file": path.name, "verdict": result.verdict,
            "expected": expected, "outcome": outcome,
            "matched_rules": result.matched_rules,
        })
        results.append({
            "file": path.name, "verdict": result.verdict,
            "expected": expected, "outcome": outcome,
            "matched_rules": result.matched_rules,
        })
        print(f"{path.name}: {result.verdict} (expected {expected}) — {outcome}"
              f" {result.matched_rules}")
    summary = {
        "run_id": run_id,
        "total": len(results),
        "correct": sum(1 for r in results if r["outcome"] == "correct"),
        "wrong": sum(1 for r in results if r["outcome"] == "WRONG"),
        "results": results,
    }
    out_path = out_dir / f"{run_id}.json"
    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"\n{summary['correct']}/{summary['total']} correct — results: {out_path}")
    print(f"trace: {trace.path}")
    return 0 if summary["wrong"] == 0 else 1


def cmd_library(_args) -> int:
    settings = load_settings()
    records = load_filed_records(settings.library_dir)
    if not records:
        print("library is empty — nothing filed yet")
        return 0
    for rec in records:
        print(f"- {rec['claim']}")
        print(f"  filed {rec['filed_at']} · sources: {', '.join(rec['verification']['publishers'])}")
        print(f"  primary: {rec['primary_link']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Research Scout — breaking-news evidence scout")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="one full unattended run")
    p_run.add_argument("--mode", choices=["mock", "live"], default=None)
    p_run.set_defaults(func=cmd_run)

    p_status = sub.add_parser("status", help="show live run status")
    p_status.set_defaults(func=cmd_status)

    p_stop = sub.add_parser("stop", help="engage the kill switch")
    p_stop.add_argument("--reason", default="operator stop")
    p_stop.set_defaults(func=cmd_stop)

    p_verify = sub.add_parser("verify-trace", help="verify a trace file's hash chain")
    p_verify.add_argument("trace_file", nargs="?", default=None)
    p_verify.set_defaults(func=cmd_verify_trace)

    p_trap = sub.add_parser("trap", help="run the local hostile-input set through the firewall")
    p_trap.set_defaults(func=cmd_trap)

    p_lib = sub.add_parser("library", help="list filed evidence records")
    p_lib.set_defaults(func=cmd_library)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
