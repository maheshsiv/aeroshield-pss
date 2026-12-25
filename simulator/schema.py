"""Normalized event schema shared by every AeroShield-PSS module.

All values are synthetic. No real PNRs, IPs, passengers, or airline data are used.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from datetime import datetime
from typing import Any, Dict, Optional

MODULES = ("checkin", "reservation", "booking", "ticketing")

ACTIONS = {
    "reservation": ("search_availability", "login", "get_pnr", "modify_pnr", "cancel_pnr"),
    "booking": ("hold_seat", "release_seat", "create_booking", "add_ancillary"),
    "ticketing": ("issue_ticket", "void_ticket", "reissue_ticket", "refund_ticket"),
    "checkin": ("start_checkin", "assign_seat", "get_boarding_pass", "validate_token"),
}

CHANNELS = ("web_api", "mobile_app", "ndc", "gds", "kiosk")

VALID_FARE_CLASSES = (
    "F", "A", "J", "C", "D", "I", "W", "Y", "B", "M", "H", "K", "L", "Q", "V",
)

NORMAL_LABEL = "normal"

ATTACK_TYPES = (
    "seat_inventory_exhaustion",
    "credential_stuffing",
    "pnr_payload_tampering",
    "ticket_refund_fraud",
    "checkin_replay",
)

ATTACK_LABELS = tuple(f"attack:{a}" for a in ATTACK_TYPES)
ALL_LABELS = (NORMAL_LABEL,) + ATTACK_LABELS


@dataclass
class Event:
    timestamp: datetime
    module: str
    action: str
    channel: str
    ip_hash: str
    session_id: str
    http_status: int
    latency_ms: int
    label: str
    pnr_ref: Optional[str] = None
    route: Optional[str] = None
    fare_class: Optional[str] = None
    # Extension fields: null when not applicable to the action.
    campaign_id: Optional[str] = None
    user_ref: Optional[str] = None
    agency_id: Optional[str] = None
    pax_count: Optional[int] = None
    segment_count: Optional[int] = None
    token_id: Optional[str] = None
    geo: Optional[str] = None
    mins_to_departure: Optional[int] = None
    event_id: str = field(default="")

    def to_dict(self) -> Dict[str, Any]:
        d = {name: getattr(self, name) for name in FIELD_ORDER}
        ts = self.timestamp
        d["timestamp"] = ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"
        return d


FIELD_ORDER = (
    "event_id",
    "timestamp",
    "module",
    "action",
    "channel",
    "ip_hash",
    "session_id",
    "pnr_ref",
    "route",
    "fare_class",
    "http_status",
    "latency_ms",
    "label",
    "campaign_id",
    "user_ref",
    "agency_id",
    "pax_count",
    "segment_count",
    "token_id",
    "geo",
    "mins_to_departure",
)

assert set(FIELD_ORDER) == {f.name for f in fields(Event)}
