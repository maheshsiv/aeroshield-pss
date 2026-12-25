"""Zero-dependency local web UI for testing the AeroShield-PSS simulator.

Run with:
    python -m simulator.ui [--port 8080] [--host 127.0.0.1]
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
import time
import urllib.parse
from collections import Counter
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List

from detector import Detector, build_recommendations

from . import __version__
from .engine import ATTACK_GENERATORS, Simulator, generate
from .schema import ATTACK_TYPES, FIELD_ORDER, NORMAL_LABEL, Event
from .writers import summarize

HTML_PATH = Path(__file__).with_name("ui.html")


class _State:
    events: List[Event] = []
    event_dicts: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {}
    attack_seq: int = 0


STATE = _State()


def _timeline_buckets(events: List[Event], buckets: int = 24) -> List[Dict[str, Any]]:
    if not events:
        return []
    t0 = events[0].timestamp.timestamp()
    t1 = events[-1].timestamp.timestamp()
    span = max(t1 - t0, 1.0)
    out = [{"bucket": i, "normal": 0, "attack": 0} for i in range(buckets)]
    for e in events:
        idx = min(buckets - 1, int((e.timestamp.timestamp() - t0) / span * buckets))
        if e.label == NORMAL_LABEL:
            out[idx]["normal"] += 1
        else:
            out[idx]["attack"] += 1
    return out


def _campaigns_summary(events: List[Event]) -> List[Dict[str, Any]]:
    groups: Dict[str, Dict[str, Any]] = {}
    for e in events:
        if not e.campaign_id:
            continue
        g = groups.get(e.campaign_id)
        ts = e.to_dict()["timestamp"]
        if g is None:
            groups[e.campaign_id] = {
                "campaign_id": e.campaign_id,
                "label": e.label,
                "count": 1,
                "first_ts": ts,
                "last_ts": ts,
            }
        else:
            g["count"] += 1
            g["last_ts"] = ts
    return sorted(groups.values(), key=lambda x: x["first_ts"])


def _run_generate(params: Dict[str, Any]) -> Dict[str, Any]:
    n_events = max(100, min(100_000, int(params.get("events", 12_000))))
    attack_ratio = max(0.0, min(0.9, float(params.get("attack_ratio", 0.15))))
    seed = int(params.get("seed", 42))
    hours = max(1.0, min(168.0, float(params.get("hours", 24.0))))
    raw_attacks = params.get("attacks")
    if raw_attacks is None:
        selected = list(ATTACK_TYPES)
    else:
        selected = [a for a in raw_attacks if a in ATTACK_TYPES]

    t0 = time.perf_counter()
    events = generate(
        n_events=n_events,
        attack_ratio=attack_ratio if selected else 0.0,
        seed=seed,
        hours=hours,
        attack_types=selected,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)

    STATE.events = events
    STATE.event_dicts = [e.to_dict() for e in events]
    STATE.summary = summarize(
        events,
        generator=f"aeroshield-pss simulator {__version__}",
        seed=seed,
        attack_ratio=attack_ratio,
        window_hours=hours,
        elapsed_ms=elapsed_ms,
    )
    return {
        "summary": STATE.summary,
        "timeline": _timeline_buckets(events),
        "campaigns": _campaigns_summary(events),
        "by_status": dict(sorted(Counter(str(e.http_status) for e in events).items())),
    }


def _run_attack(params: Dict[str, Any]) -> Dict[str, Any]:
    attack = params.get("attack", "seat_inventory_exhaustion")
    budget = max(10, min(2000, int(params.get("count", 150))))
    targets = list(ATTACK_TYPES) if attack == "all" else [attack]
    for a in targets:
        if a not in ATTACK_GENERATORS:
            raise ValueError(f"Unknown attack type: {a}")

    STATE.attack_seq += 1
    seed = int(params.get("seed", int(time.time() * 1000) % 1_000_000 + STATE.attack_seq))
    sim = Simulator(seed=seed)

    t0 = time.perf_counter()
    injected: List[Event] = []
    per = max(10, budget // len(targets))
    for name in targets:
        injected.extend(ATTACK_GENERATORS[name](sim, per))
    # Prefix campaign IDs with run sequence so repeated launches stay distinct.
    new_campaigns = []
    for e in injected:
        if e.campaign_id:
            e.campaign_id = f"live{STATE.attack_seq}_{e.campaign_id}"
            if e.campaign_id not in new_campaigns:
                new_campaigns.append(e.campaign_id)

    events = sorted(STATE.events + injected, key=lambda e: (e.timestamp, e.session_id))
    for i, e in enumerate(events, 1):
        e.event_id = f"evt_{i:06d}"

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
    STATE.events = events
    STATE.event_dicts = [e.to_dict() for e in events]
    STATE.summary = summarize(
        events,
        generator=f"aeroshield-pss simulator {__version__}",
        seed=STATE.summary.get("seed", seed),
        attack_ratio=STATE.summary.get("attack_ratio", 0.15),
        window_hours=STATE.summary.get("window_hours", 24.0),
        elapsed_ms=elapsed_ms,
    )
    return {
        "injected": len(injected),
        "new_campaigns": new_campaigns,
        "summary": STATE.summary,
        "timeline": _timeline_buckets(events),
        "campaigns": _campaigns_summary(events),
        "by_status": dict(sorted(Counter(str(e.http_status) for e in events).items())),
    }


def _filter_events(qs: Dict[str, List[str]]) -> Dict[str, Any]:
    label = (qs.get("label") or [""])[0].strip()
    module = (qs.get("module") or [""])[0].strip()
    campaign = (qs.get("campaign_id") or [""])[0].strip()
    status = (qs.get("http_status") or [""])[0].strip()
    q = (qs.get("q") or [""])[0].strip().lower()
    offset = max(0, int((qs.get("offset") or ["0"])[0]))
    limit = max(1, min(200, int((qs.get("limit") or ["50"])[0])))

    matched = []
    for d in STATE.event_dicts:
        if label and d["label"] != label:
            continue
        if module and d["module"] != module:
            continue
        if campaign and d["campaign_id"] != campaign:
            continue
        if status and str(d["http_status"]) != status:
            continue
        if q:
            hay = " ".join(
                str(d[k])
                for k in ("event_id", "action", "channel", "ip_hash", "session_id",
                          "pnr_ref", "route", "fare_class", "campaign_id",
                          "user_ref", "agency_id", "token_id", "geo")
                if d[k] is not None
            ).lower()
            if q not in hay:
                continue
        matched.append(d)

    return {
        "total": len(matched),
        "offset": offset,
        "limit": limit,
        "events": matched[offset : offset + limit],
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        return  # keep terminal output clean

    def _send_json(self, data: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(data, separators=(",", ":")).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (ConnectionAbortedError, BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)

        if parsed.path in ("/", "/index.html"):
            body = HTML_PATH.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed.path == "/api/meta":
            self._send_json({
                "version": __version__,
                "attack_types": list(ATTACK_TYPES),
                "has_data": bool(STATE.events),
            })
            return

        if parsed.path == "/api/events":
            self._send_json(_filter_events(qs))
            return

        if parsed.path == "/api/download":
            fmt = (qs.get("format") or ["jsonl"])[0]
            if fmt == "csv":
                buf = io.StringIO()
                w = csv.DictWriter(buf, fieldnames=FIELD_ORDER)
                w.writeheader()
                for d in STATE.event_dicts:
                    w.writerow({k: ("" if v is None else v) for k, v in d.items()})
                body = buf.getvalue().encode("utf-8")
                ctype, fname = "text/csv; charset=utf-8", "events.csv"
            else:
                body = ("\n".join(json.dumps(d, separators=(",", ":")) for d in STATE.event_dicts) + "\n").encode("utf-8")
                ctype, fname = "application/x-ndjson; charset=utf-8", "events.jsonl"
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path not in ("/api/generate", "/api/attack", "/api/detect"):
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        try:
            params = json.loads(raw.decode("utf-8")) if raw else {}
            if parsed.path == "/api/generate":
                result = _run_generate(params)
            elif parsed.path == "/api/attack":
                result = _run_attack(params)
            else:
                threshold = float(params.get("threshold", 0.60))
                t0 = time.perf_counter()
                det = Detector(threshold=threshold).evaluate_stream(STATE.events)
                det["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 1)
                det["recommendations"] = build_recommendations(det["alert_counts"])
                det["alerts"] = det["alerts"][:100]  # top 100 for UI display
                result = det
        except Exception as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return
        self._send_json(result)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m simulator.ui",
                                description="Run the local AeroShield-PSS Simulator UI.")
    p.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    p.add_argument("--port", type=int, default=8080, help="port (default 8080)")
    args = p.parse_args(argv)

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"AeroShield-PSS Simulator UI running at http://{args.host}:{args.port}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
