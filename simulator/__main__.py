"""CLI: python -m simulator [--events N] [--seed S] [--out DIR]"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .engine import DEFAULT_START, generate
from .schema import ATTACK_TYPES
from .writers import summarize, write_csv, write_jsonl


def _parse_start(s: str) -> datetime:
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m simulator",
                                description="Generate labeled synthetic airline PSS API events.")
    p.add_argument("--events", type=int, default=12_000, help="minimum events to emit (default 12000)")
    p.add_argument("--attack-ratio", type=float, default=0.15, help="share of attack events (default 0.15)")
    p.add_argument("--seed", type=int, default=42, help="RNG seed for reproducible datasets")
    p.add_argument("--start", type=_parse_start, default=DEFAULT_START,
                   help="window start, ISO-8601 UTC (default 2026-12-12T00:00:00Z)")
    p.add_argument("--hours", type=float, default=24.0, help="simulated window length in hours")
    p.add_argument("--attacks", nargs="+", choices=ATTACK_TYPES, help="subset of attacks to inject")
    p.add_argument("--format", choices=("jsonl", "csv", "both"), default="both")
    p.add_argument("--out", type=Path, default=Path("data"), help="output directory (default ./data)")
    p.add_argument("--version", action="version", version=f"aeroshield-pss simulator {__version__}")
    args = p.parse_args(argv)

    t0 = time.perf_counter()
    events = generate(n_events=args.events, attack_ratio=args.attack_ratio, seed=args.seed,
                      start=args.start, hours=args.hours, attack_types=args.attacks)
    args.out.mkdir(parents=True, exist_ok=True)
    written = []
    if args.format in ("jsonl", "both"):
        write_jsonl(events, args.out / "events.jsonl")
        written.append(args.out / "events.jsonl")
    if args.format in ("csv", "both"):
        write_csv(events, args.out / "events.csv")
        written.append(args.out / "events.csv")

    summary = summarize(events, generator=f"aeroshield-pss simulator {__version__}",
                        seed=args.seed, attack_ratio=args.attack_ratio, window_hours=args.hours)
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print(f"Generated {len(events):,} events in {time.perf_counter() - t0:.2f}s (seed={args.seed})")
    for label, n in summary["by_label"].items():
        print(f"  {label:<36} {n:>7,}")
    for path in written + [args.out / "summary.json"]:
        print(f"  -> {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
