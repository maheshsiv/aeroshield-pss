"""JSONL / CSV / summary writers."""

from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List

from .schema import FIELD_ORDER, Event


def write_jsonl(events: Iterable[Event], path: Path) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for e in events:
            f.write(json.dumps(e.to_dict(), separators=(",", ":")) + "\n")


def write_csv(events: Iterable[Event], path: Path) -> None:
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELD_ORDER)
        w.writeheader()
        for e in events:
            w.writerow({k: ("" if v is None else v) for k, v in e.to_dict().items()})


def summarize(events: List[Event], **meta) -> Dict:
    return {
        **meta,
        "total_events": len(events),
        "first_timestamp": events[0].to_dict()["timestamp"] if events else None,
        "last_timestamp": events[-1].to_dict()["timestamp"] if events else None,
        "by_label": dict(sorted(Counter(e.label for e in events).items())),
        "by_module": dict(sorted(Counter(e.module for e in events).items())),
        "campaigns": len({e.campaign_id for e in events if e.campaign_id}),
    }
