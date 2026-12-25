"""CLI: python -m detector [events.jsonl] [--threshold 0.6] [--out DIR]"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import List

from simulator.schema import Event

from .scorer import Detector
from .waf import build_recommendations


def _load_jsonl(path: Path) -> List[Event]:
    events: List[Event] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            d = json.loads(line)
            d["timestamp"] = datetime.fromisoformat(d["timestamp"].replace("Z", "+00:00"))
            events.append(Event(**d))
    return events


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m detector",
                                description="Run AeroShield-PSS streaming detector on a JSONL event stream.")
    p.add_argument("input", nargs="?", type=Path, default=Path("data/events.jsonl"),
                   help="input JSONL file (default data/events.jsonl)")
    p.add_argument("--threshold", type=float, default=0.60, help="alert risk threshold (default 0.60)")
    p.add_argument("--out", type=Path, default=None, help="optional directory to write alerts.jsonl & waf_rules.json")
    args = p.parse_args(argv)

    if not args.input.exists():
        print(f"Input file not found: {args.input}. Run `python -m simulator` first.", file=sys.stderr)
        return 1

    t0 = time.perf_counter()
    events = _load_jsonl(args.input)
    result = Detector(threshold=args.threshold).evaluate_stream(events)
    recs = build_recommendations(result["alert_counts"])
    elapsed = time.perf_counter() - t0

    m = result["metrics"]
    print(f"Evaluated {result['total_events']:,} events in {elapsed:.2f}s -> {result['total_alerts']:,} alerts")
    print(f"  Precision: {m['precision']:.2%}  Recall: {m['recall']:.2%}  F1: {m['f1']:.2%}  FPR: {m['fpr']:.2%}")
    print(f"  Campaigns detected: {m['campaigns_detected']}/{m['campaigns_total']} ({m['campaign_recall']:.1%}), median TTD: {m['median_ttd_seconds']}s")
    print("  Per-attack breakdown:")
    for lbl, b in result["by_attack"].items():
        print(f"    {lbl:<36} P={b['precision']:.2%}  R={b['recall']:.2%}  F1={b['f1']:.2%}  (TP={b['tp']} FP={b['fp']} FN={b['fn']})")

    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        with (args.out / "alerts.jsonl").open("w", encoding="utf-8", newline="\n") as f:
            for a in result["alerts"]:
                f.write(json.dumps(a, separators=(",", ":")) + "\n")
        (args.out / "waf_rules.json").write_text(json.dumps(recs, indent=2) + "\n", encoding="utf-8")
        print(f"  -> {args.out / 'alerts.jsonl'}")
        print(f"  -> {args.out / 'waf_rules.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
