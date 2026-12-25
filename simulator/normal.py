"""Benign passenger and agency journeys.

Normal traffic deliberately includes noise that resembles attacks (abandoned seat
holds, mistyped logins, legitimate voids/refunds) so detectors cannot rely on
single-event rules alone.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, List

from .schema import NORMAL_LABEL, Event

if TYPE_CHECKING:
    from .engine import Simulator


def journey(sim: "Simulator") -> List[Event]:
    kind = sim.rng.choices(("booking", "manage", "checkin"), (0.45, 0.25, 0.30))[0]
    return {"booking": booking_flow, "manage": manage_flow, "checkin": checkin_flow}[kind](sim)


def _ctx(sim: "Simulator", channels, weights) -> dict:
    channel = sim.rng.choices(channels, weights)[0]
    agency = f"agy_{sim.rng.randint(100, 160)}" if channel in ("ndc", "gds") else None
    return dict(channel=channel, ip_hash=sim.new_ip_hash(), session_id=sim.new_session(),
                label=NORMAL_LABEL, agency_id=agency)


def booking_flow(sim: "Simulator") -> List[Event]:
    rng = sim.rng
    ctx = _ctx(sim, ("web_api", "mobile_app", "ndc", "gds"), (0.45, 0.35, 0.12, 0.08))
    t = sim.random_start()
    route, fare = sim.pick_route(), sim.pick_fare()
    segs = route.count("-")
    pax = rng.choices((1, 2, 3, 4), (0.55, 0.28, 0.1, 0.07))[0]
    out: List[Event] = []

    for _ in range(rng.randint(1, 4)):
        out.append(sim.event(t, "reservation", "search_availability", route=route,
                             http_status=sim.status((200, 97), (503, 1), (504, 1), (400, 1)), **ctx))
        t += sim.think(4, 60)

    pnr = sim.new_pnr()
    hold_ok = sim.status((200, 97), (409, 3))
    out.append(sim.event(t, "booking", "hold_seat", pnr_ref=pnr, route=route, fare_class=fare,
                         pax_count=pax, segment_count=segs, http_status=hold_ok, **ctx))
    t += sim.think(20, 240)
    if hold_ok != 200:
        return out

    if rng.random() < 0.22:  # abandoned cart
        if rng.random() < 0.5:
            out.append(sim.event(t, "booking", "release_seat", pnr_ref=pnr, route=route,
                                 fare_class=fare, http_status=200, **ctx))
        return out

    out.append(sim.event(t, "booking", "create_booking", pnr_ref=pnr, route=route,
                         fare_class=fare, pax_count=pax, segment_count=segs,
                         http_status=sim.status((201, 98), (422, 1), (500, 1)), **ctx))
    t += sim.think(10, 120)
    if rng.random() < 0.35:
        out.append(sim.event(t, "booking", "add_ancillary", pnr_ref=pnr, route=route,
                             http_status=200, **ctx))
        t += sim.think(5, 60)

    out.append(sim.event(t, "ticketing", "issue_ticket", pnr_ref=pnr, route=route,
                         fare_class=fare, pax_count=pax, segment_count=segs,
                         http_status=sim.status((200, 98), (502, 2)), **ctx))
    t += sim.think(60, 3600)

    if ctx["agency_id"] and rng.random() < 0.04:  # legitimate same-day agency void
        out.append(sim.event(t, "ticketing", "void_ticket", pnr_ref=pnr, route=route,
                             fare_class=fare, http_status=200, **ctx))
    return out


def manage_flow(sim: "Simulator") -> List[Event]:
    rng = sim.rng
    ctx = _ctx(sim, ("web_api", "mobile_app"), (0.55, 0.45))
    t = sim.random_start()
    user, pnr, route = sim.new_user(), sim.new_pnr(), sim.pick_route()
    fare = sim.pick_fare()
    out: List[Event] = []

    for _ in range(3):  # occasional password typo, then success
        ok = rng.random() > 0.05
        out.append(sim.event(t, "reservation", "login", user_ref=user,
                             http_status=200 if ok else 401, **ctx))
        t += sim.think(3, 20)
        if ok:
            break
    else:
        return out

    out.append(sim.event(t, "reservation", "get_pnr", user_ref=user, pnr_ref=pnr, route=route,
                         fare_class=fare, http_status=sim.status((200, 97), (404, 3)), **ctx))
    t += sim.think(10, 120)

    r = rng.random()
    if r < 0.30:
        out.append(sim.event(t, "reservation", "modify_pnr", user_ref=user, pnr_ref=pnr,
                             route=route, fare_class=fare, pax_count=rng.randint(1, 3),
                             segment_count=route.count("-"), http_status=200, **ctx))
        if rng.random() < 0.4:
            t += sim.think(20, 180)
            out.append(sim.event(t, "ticketing", "reissue_ticket", user_ref=user, pnr_ref=pnr,
                                 route=route, fare_class=fare, http_status=200, **ctx))
    elif r < 0.38:
        out.append(sim.event(t, "reservation", "cancel_pnr", user_ref=user, pnr_ref=pnr,
                             route=route, http_status=200, **ctx))
        t += sim.think(5, 60)
        out.append(sim.event(t, "ticketing", "refund_ticket", user_ref=user, pnr_ref=pnr,
                             route=route, fare_class=fare, http_status=200, **ctx))
    return out


def checkin_flow(sim: "Simulator") -> List[Event]:
    rng = sim.rng
    ctx = _ctx(sim, ("web_api", "mobile_app", "kiosk"), (0.35, 0.45, 0.20))
    t = sim.random_start()
    route, pnr, fare = sim.pick_route(), sim.new_pnr(), sim.pick_fare()
    origin = route.split("-")[0]
    mins = rng.randint(45, 1440) if ctx["channel"] != "kiosk" else rng.randint(40, 180)
    base = dict(pnr_ref=pnr, route=route, fare_class=fare, geo=origin, **ctx)
    out: List[Event] = []

    out.append(sim.event(t, "checkin", "start_checkin", mins_to_departure=mins,
                         pax_count=rng.randint(1, 3), http_status=sim.status((200, 98), (404, 2)),
                         **base))
    t += sim.think(10, 90)
    if rng.random() < 0.5:
        out.append(sim.event(t, "checkin", "assign_seat", http_status=sim.status((200, 95), (409, 5)),
                             mins_to_departure=mins, **base))
        t += sim.think(5, 60)

    token = sim.new_token()
    out.append(sim.event(t, "checkin", "get_boarding_pass", token_id=token, http_status=200,
                         mins_to_departure=mins, **base))

    if rng.random() < 0.6:  # single gate/security scan of the token, at the origin
        gate_mins = rng.randint(15, min(mins, 60))
        t += sim.think(max(0, (mins - gate_mins) * 60 - 1), (mins - gate_mins) * 60)
        out.append(sim.event(t, "checkin", "validate_token", token_id=token, http_status=200,
                             mins_to_departure=gate_mins, **{**base, "channel": "kiosk",
                                                             "ip_hash": sim.new_ip_hash()}))
    return out
