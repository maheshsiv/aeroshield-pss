"""Simulation engine: shared randomness, identifiers, and the top-level generate()."""

from __future__ import annotations

import hashlib
import math
import random
import string
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Optional

from . import attacks, normal
from .constants import BASE_LATENCY_MS, FARE_MIX, ROUTES
from .schema import ATTACK_TYPES, Event

DEFAULT_START = datetime(2026, 12, 12, 0, 0, 0, tzinfo=timezone.utc)

_PNR_CHARS = string.ascii_uppercase + string.digits


class Simulator:
    def __init__(self, seed: int = 42, start: datetime = DEFAULT_START, hours: float = 24.0):
        self.rng = random.Random(seed)
        self.salt = f"aeroshield-pss:{seed}"
        self.start = start
        self.window = timedelta(hours=hours)
        self._session_n = 0
        self._token_n = 0
        self._campaign_n = 0
        self._pnrs: set = set()
        self._routes, self._route_w = zip(*ROUTES)
        self._fares, self._fare_w = zip(*FARE_MIX)

    # --- identifiers -------------------------------------------------------

    def new_session(self) -> str:
        self._session_n += 1
        return f"sess_{self._session_n:06d}"

    def new_token(self) -> str:
        self._token_n += 1
        return f"tok_{self._token_n:06d}"

    def new_campaign(self, attack: str) -> str:
        self._campaign_n += 1
        return f"cmp_{attack[:4]}_{self._campaign_n:03d}"

    def new_pnr(self) -> str:
        while True:
            pnr = "SY" + "".join(self.rng.choices(_PNR_CHARS, k=4))
            if pnr not in self._pnrs:
                self._pnrs.add(pnr)
                return pnr

    def new_user(self) -> str:
        return f"usr_{self.rng.getrandbits(32):08x}"

    def new_ip_hash(self) -> str:
        ip = ".".join(str(self.rng.randint(1, 254)) for _ in range(4))
        return hashlib.sha256(f"{self.salt}|{ip}".encode()).hexdigest()[:16]

    # --- sampling ----------------------------------------------------------

    def pick_route(self) -> str:
        return self.rng.choices(self._routes, self._route_w)[0]

    def pick_fare(self) -> str:
        return self.rng.choices(self._fares, self._fare_w)[0]

    def latency(self, action: str, load: float = 1.0) -> int:
        base = BASE_LATENCY_MS.get(action, 120) * load
        return max(5, int(self.rng.lognormvariate(math.log(base), 0.35)))

    def think(self, lo: float, hi: float) -> timedelta:
        return timedelta(seconds=self.rng.uniform(lo, hi))

    def burst_gap(self, mean_s: float) -> timedelta:
        return timedelta(seconds=self.rng.expovariate(1.0 / mean_s))

    def random_start(self, diurnal: bool = True) -> datetime:
        """Start time in the window; diurnal traffic peaks mid-afternoon UTC."""
        span = self.window.total_seconds()
        while True:
            t = self.start + timedelta(seconds=self.rng.uniform(0, span * 0.95))
            if not diurnal:
                return t
            hour = t.hour + t.minute / 60
            weight = 0.25 + 0.75 * (1 + math.cos(2 * math.pi * (hour - 14) / 24)) / 2
            if self.rng.random() < weight:
                return t

    def status(self, *weighted: tuple) -> int:
        codes, weights = zip(*weighted)
        return self.rng.choices(codes, weights)[0]

    def event(self, t: datetime, module: str, action: str, **kw) -> Event:
        load = kw.pop("load", 1.0)
        return Event(timestamp=t, module=module, action=action,
                     latency_ms=self.latency(action, load), **kw)


AttackFn = Callable[[Simulator, int], List[Event]]

ATTACK_GENERATORS: Dict[str, AttackFn] = {
    "seat_inventory_exhaustion": attacks.seat_inventory_exhaustion,
    "credential_stuffing": attacks.credential_stuffing,
    "pnr_payload_tampering": attacks.pnr_payload_tampering,
    "ticket_refund_fraud": attacks.ticket_refund_fraud,
    "checkin_replay": attacks.checkin_replay,
}
assert tuple(ATTACK_GENERATORS) == ATTACK_TYPES


def generate(
    n_events: int = 12_000,
    attack_ratio: float = 0.15,
    seed: int = 42,
    start: datetime = DEFAULT_START,
    hours: float = 24.0,
    attack_types: Optional[List[str]] = None,
) -> List[Event]:
    """Generate a time-ordered, labeled stream of at least ``n_events`` events."""
    if not 0.0 <= attack_ratio < 1.0:
        raise ValueError("attack_ratio must be in [0, 1)")
    sim = Simulator(seed=seed, start=start, hours=hours)
    selected = attack_types or list(ATTACK_TYPES)

    events: List[Event] = []
    if selected and attack_ratio > 0:
        per_attack = max(1, int(n_events * attack_ratio / len(selected)))
        for name in selected:
            events.extend(ATTACK_GENERATORS[name](sim, per_attack))

    while len(events) < n_events:
        events.extend(normal.journey(sim))

    events.sort(key=lambda e: (e.timestamp, e.session_id))
    for i, e in enumerate(events, 1):
        e.event_id = f"evt_{i:06d}"
    return events
