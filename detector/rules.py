"""Stateful streaming detection rules for the 5 AeroShield-PSS attack families.

IMPORTANT: Rules NEVER read ``label`` or ``campaign_id`` — only observable API fields.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Deque, Dict, List, Optional, Set, Tuple

from simulator.schema import VALID_FARE_CLASSES, Event


@dataclass
class RuleHit:
    attack_type: str
    score: float  # 0.0 - 1.0 contribution
    reason: str


def _is_valid_pnr(pnr: Optional[str]) -> bool:
    return bool(pnr) and len(pnr) == 6 and pnr.isalnum() and pnr.isupper()


def _is_valid_route(route: Optional[str]) -> bool:
    if not route or "-" not in route:
        return False
    parts = route.split("-")
    if any(len(p) != 3 or not p.isalpha() or not p.isupper() or p == "XXX" for p in parts):
        return False
    if parts[0] == parts[-1]:
        return False
    return True


class StreamingRuleEngine:
    """Evaluates events in timestamp order using sliding windows and stateful trackers."""

    def __init__(self) -> None:
        # 1. Seat-inventory exhaustion: recent hold_seat timestamps per IP and per route
        self._ip_holds: Dict[str, Deque[datetime]] = defaultdict(deque)
        self._route_holds: Dict[str, Deque[datetime]] = defaultdict(deque)
        self._ip_tickets: Dict[str, int] = defaultdict(int)

        # 2. Credential stuffing: recent auth/lookup failures globally and per IP
        self._global_auth_fails: Deque[datetime] = deque()
        self._ip_auth_fails: Dict[str, Deque[datetime]] = defaultdict(deque)
        self._session_seen: Set[str] = set()

        # 4. Ticket refund fraud: recent ticketing actions per PNR and per agency
        self._pnr_ticketing: Dict[str, Deque[Tuple[datetime, str]]] = defaultdict(deque)
        self._agency_ticketing: Dict[str, Deque[Tuple[datetime, str]]] = defaultdict(deque)

        # 5. Check-in replay: token_id -> first seen (ip_hash, geo, timestamp) + all ips/geos
        self._token_ips: Dict[str, Set[str]] = defaultdict(set)
        self._token_geos: Dict[str, Set[str]] = defaultdict(set)
        self._token_count: Dict[str, int] = defaultdict(int)

    @staticmethod
    def _prune(dq: Deque, cutoff: datetime, key_fn=lambda x: x) -> None:
        while dq and key_fn(dq[0]) < cutoff:
            dq.popleft()

    def evaluate(self, e: Event) -> List[RuleHit]:
        hits: List[RuleHit] = []
        t = e.timestamp

        # --- Rule 3: PNR / Booking Payload Tampering (stateless schema checks) ---
        if e.action in ("create_booking", "modify_pnr", "hold_seat", "issue_ticket"):
            tamper_reasons = []
            if e.fare_class is not None and e.fare_class not in VALID_FARE_CLASSES:
                tamper_reasons.append(f"invalid fare_class={e.fare_class!r}")
            if e.pax_count is not None and not (1 <= e.pax_count <= 9):
                tamper_reasons.append(f"invalid pax_count={e.pax_count}")
            if e.route is not None and not _is_valid_route(e.route):
                tamper_reasons.append(f"malformed route={e.route!r}")
            elif e.route is not None and e.segment_count is not None and e.segment_count != e.route.count("-"):
                tamper_reasons.append(f"segment_count={e.segment_count} != legs={e.route.count('-')}")
            if e.pnr_ref is not None and not _is_valid_pnr(e.pnr_ref):
                tamper_reasons.append(f"malformed pnr_ref={e.pnr_ref!r}")
            if tamper_reasons:
                hits.append(RuleHit(
                    attack_type="pnr_payload_tampering",
                    score=0.95,
                    reason="; ".join(tamper_reasons),
                ))

        # --- Rule 1: Seat-Inventory Exhaustion ---
        if e.module == "ticketing" and e.action == "issue_ticket" and e.http_status == 200:
            self._ip_tickets[e.ip_hash] += 1
        elif e.module == "booking" and e.action == "hold_seat":
            win = t - timedelta(seconds=60)
            ip_dq = self._ip_holds[e.ip_hash]
            ip_dq.append(t)
            self._prune(ip_dq, win)

            if e.route:
                rt_dq = self._route_holds[e.route]
                rt_dq.append(t)
                self._prune(rt_dq, win)
                rt_rate = len(rt_dq)
            else:
                rt_rate = 0

            ip_rate = len(ip_dq)
            large_party = (e.pax_count or 0) >= 4
            no_tickets = self._ip_tickets[e.ip_hash] == 0

            if (ip_rate >= 3 and no_tickets) or (rt_rate >= 10 and large_party and no_tickets):
                score = min(0.98, 0.65 + 0.05 * min(ip_rate, 6) + (0.10 if large_party else 0.0))
                hits.append(RuleHit(
                    attack_type="seat_inventory_exhaustion",
                    score=score,
                    reason=f"hold_seat burst: ip_rate={ip_rate}/min, route_rate={rt_rate}/min, pax={e.pax_count}",
                ))

        # --- Rule 2: Credential Stuffing ---
        is_new_session = e.session_id not in self._session_seen
        self._session_seen.add(e.session_id)
        if e.module == "reservation" and e.action in ("login", "get_pnr"):
            win = t - timedelta(seconds=30)
            if e.http_status in (401, 404, 429):
                self._global_auth_fails.append(t)
                self._ip_auth_fails[e.ip_hash].append(t)
            self._prune(self._global_auth_fails, win)
            self._prune(self._ip_auth_fails[e.ip_hash], win)

            g_fails = len(self._global_auth_fails)
            ip_fails = len(self._ip_auth_fails[e.ip_hash])
            if (g_fails >= 8 and is_new_session) or ip_fails >= 4:
                score = min(0.97, 0.65 + 0.03 * min(g_fails, 10))
                hits.append(RuleHit(
                    attack_type="credential_stuffing",
                    score=score,
                    reason=f"auth/PNR failure spike: global={g_fails}/30s, ip={ip_fails}/30s, status={e.http_status}",
                ))

        # --- Rule 4: Ticket Reissue / Refund Fraud ---
        if e.module == "ticketing" and e.action in ("issue_ticket", "void_ticket", "reissue_ticket", "refund_ticket"):
            win = t - timedelta(minutes=20)
            if e.pnr_ref:
                pq = self._pnr_ticketing[e.pnr_ref]
                pq.append((t, e.action))
                self._prune(pq, win, key_fn=lambda x: x[0])
                pnr_ops = len(pq)
            else:
                pnr_ops = 0

            ag_ops = 0
            ag_refunds = 0
            if e.agency_id:
                aq = self._agency_ticketing[e.agency_id]
                aq.append((t, e.action))
                self._prune(aq, win, key_fn=lambda x: x[0])
                ag_ops = len(aq)
                ag_refunds = sum(1 for _, act in aq if act in ("void_ticket", "reissue_ticket", "refund_ticket"))

            if pnr_ops >= 3 or (ag_ops >= 5 and ag_refunds >= 3):
                score = min(0.96, 0.68 + 0.06 * min(pnr_ops, 5))
                hits.append(RuleHit(
                    attack_type="ticket_refund_fraud",
                    score=score,
                    reason=f"ticketing loop: pnr_ops={pnr_ops}/20m, agency={e.agency_id} ({ag_refunds}/{ag_ops} void/reissue/refund)",
                ))

        # --- Rule 5: Check-In API Replay ---
        if e.module == "checkin" and e.token_id:
            self._token_ips[e.token_id].add(e.ip_hash)
            if e.geo:
                self._token_geos[e.token_id].add(e.geo)
            self._token_count[e.token_id] += 1

            n_geos = len(self._token_geos[e.token_id])
            n_ips = len(self._token_ips[e.token_id])
            n_uses = self._token_count[e.token_id]

            # Normal check-in has at most 2 uses (get_boarding_pass + 1 gate scan) at the same origin geo.
            if n_geos >= 2 or n_uses >= 3 or (n_ips >= 3):
                score = min(0.98, 0.72 + 0.08 * min(n_geos, 3) + (0.08 if (e.mins_to_departure or 999) <= 90 else 0.0))
                hits.append(RuleHit(
                    attack_type="checkin_replay",
                    score=score,
                    reason=f"token {e.token_id} reused: uses={n_uses}, distinct_geos={n_geos}, distinct_ips={n_ips}, mins_to_dep={e.mins_to_departure}",
                ))

        return hits
