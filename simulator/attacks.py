"""The five v0.1 synthetic attack generators.

Each generator takes the shared Simulator and an event budget and returns one or
more attack campaigns. Every attack event carries ``label="attack:<type>"`` and a
``campaign_id`` so benchmarks can score both per-event and per-campaign detection.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Callable, List

from .constants import AIRPORT_POOL, POPULAR
from .schema import NORMAL_LABEL, Event

if TYPE_CHECKING:
    from .engine import Simulator


def _campaigns(sim: "Simulator", budget: int, lo: int, hi: int,
               build: Callable[["Simulator", int], List[Event]]) -> List[Event]:
    out: List[Event] = []
    emitted = 0
    while emitted < budget:
        batch = build(sim, min(budget - emitted, sim.rng.randint(lo, hi)))
        emitted += sum(e.label != NORMAL_LABEL for e in batch)
        out.extend(batch)
    return out


# 1. Seat-inventory exhaustion -------------------------------------------------

def seat_inventory_exhaustion(sim: "Simulator", budget: int) -> List[Event]:
    """Bot bursts of seat holds on popular routes that never proceed to ticketing."""

    def build(sim: "Simulator", n: int) -> List[Event]:
        rng = sim.rng
        label, cid = "attack:seat_inventory_exhaustion", sim.new_campaign("seat_inventory_exhaustion")
        ips = [sim.new_ip_hash() for _ in range(rng.randint(3, 12))]
        routes = rng.sample(POPULAR, rng.randint(1, 3))
        fare = rng.choice(("Y", "B", "M"))
        channel = rng.choice(("web_api", "mobile_app"))
        t = sim.random_start(diurnal=False)
        sid = sim.new_session()
        out = []
        for i in range(n):
            if rng.random() < 0.3:
                sid = sim.new_session()
            sold_out = rng.random() < 0.6 * i / max(n, 1)
            out.append(sim.event(
                t, "booking", "hold_seat", channel=channel, ip_hash=rng.choice(ips),
                session_id=sid, pnr_ref=sim.new_pnr(), route=rng.choice(routes),
                fare_class=fare, pax_count=rng.choice((4, 6, 9)), segment_count=1,
                http_status=409 if sold_out else sim.status((200, 92), (429, 8)),
                label=label, campaign_id=cid, load=1.0 + 1.5 * i / max(n, 1)))
            t += sim.burst_gap(0.4)
        return out

    return _campaigns(sim, budget, 120, 400, build)


# 2. Credential stuffing -------------------------------------------------------

def credential_stuffing(sim: "Simulator", budget: int) -> List[Event]:
    """High-velocity failed logins and PNR lookup probes from rotating IPs/sessions."""

    def build(sim: "Simulator", n: int) -> List[Event]:
        rng = sim.rng
        label, cid = "attack:credential_stuffing", sim.new_campaign("credential_stuffing")
        ips = [sim.new_ip_hash() for _ in range(rng.randint(30, 200))]
        t = sim.random_start(diurnal=False)
        out = []
        for _ in range(n):
            common = dict(channel=rng.choice(("web_api", "mobile_app")), ip_hash=rng.choice(ips),
                          session_id=sim.new_session(), label=label, campaign_id=cid)
            if rng.random() < 0.75:
                out.append(sim.event(t, "reservation", "login", user_ref=sim.new_user(),
                                     http_status=sim.status((401, 90), (200, 4), (429, 6)), **common))
            else:
                out.append(sim.event(t, "reservation", "get_pnr", pnr_ref=sim.new_pnr(),
                                     http_status=sim.status((404, 88), (200, 3), (429, 9)), **common))
            t += sim.burst_gap(0.25)
        return out

    return _campaigns(sim, budget, 150, 500, build)


# 3. PNR / booking payload tampering -------------------------------------------

_BAD_FARES = ("Z", "YY", "", "J*", "F'", "0", "y")
_BAD_ROUTES = ("JFK-JFK", "XXX-LHR", "JFK-LHR-", "LHR", "JFK--LHR")


def _bad_pnr(sim: "Simulator") -> str:
    good = sim.new_pnr()
    return sim.rng.choice((good.lower(), good + "X9", good[:3], good + "'--", "", "SY%00"))


def pnr_payload_tampering(sim: "Simulator", budget: int) -> List[Event]:
    """Manipulated fare classes, inconsistent pax/segment counts, malformed NDC fields."""

    def build(sim: "Simulator", n: int) -> List[Event]:
        rng = sim.rng
        label, cid = "attack:pnr_payload_tampering", sim.new_campaign("pnr_payload_tampering")
        channel = rng.choice(("ndc", "web_api"))
        ips = [sim.new_ip_hash() for _ in range(rng.randint(1, 3))]
        sid = sim.new_session()
        t = sim.random_start(diurnal=False)
        out = []
        for _ in range(n):
            route = sim.pick_route()
            f = dict(pnr_ref=sim.new_pnr(), route=route, fare_class=sim.pick_fare(),
                     pax_count=rng.randint(1, 3), segment_count=route.count("-"))
            for tamper in rng.sample(("fare", "pax", "segments", "pnr", "route"), rng.randint(1, 2)):
                if tamper == "fare":
                    f["fare_class"] = rng.choice(_BAD_FARES)
                elif tamper == "pax":
                    f["pax_count"] = rng.choice((0, -1, 99, 250))
                elif tamper == "segments":
                    f["segment_count"] = route.count("-") + rng.choice((-1, 2, 5))
                elif tamper == "pnr":
                    f["pnr_ref"] = _bad_pnr(sim)
                else:
                    f["route"] = rng.choice(_BAD_ROUTES)
            module, action = rng.choice((("booking", "create_booking"), ("reservation", "modify_pnr"),
                                         ("booking", "hold_seat"), ("ticketing", "issue_ticket")))
            out.append(sim.event(t, module, action, channel=channel, ip_hash=rng.choice(ips),
                                 session_id=sid, label=label, campaign_id=cid,
                                 http_status=sim.status((400, 45), (422, 25), (200, 25), (500, 5)),
                                 **f))
            t += sim.burst_gap(3.0)
        return out

    return _campaigns(sim, budget, 20, 80, build)


# 4. Ticket reissue / refund fraud ---------------------------------------------

def ticket_refund_fraud(sim: "Simulator", budget: int) -> List[Event]:
    """Rapid issue/void/reissue/refund loops from an unusual agency or session."""

    def build(sim: "Simulator", n: int) -> List[Event]:
        rng = sim.rng
        label, cid = "attack:ticket_refund_fraud", sim.new_campaign("ticket_refund_fraud")
        common = dict(channel=rng.choice(("ndc", "gds")), ip_hash=sim.new_ip_hash(),
                      session_id=sim.new_session(), agency_id=f"agy_{rng.randint(900, 999)}",
                      label=label, campaign_id=cid)
        t = sim.random_start(diurnal=False)
        out: List[Event] = []
        while len(out) < n:
            pnr, route = sim.new_pnr(), sim.pick_route()
            fare = rng.choice(("J", "C", "D", "Y", "B"))
            seq = ["issue_ticket"]
            for _ in range(rng.randint(2, 4)):
                seq += [rng.choice(("void_ticket", "reissue_ticket")), "reissue_ticket"]
            seq.append("refund_ticket")
            for action in seq:
                if len(out) >= n:
                    break
                out.append(sim.event(t, "ticketing", action, pnr_ref=pnr, route=route,
                                     fare_class=fare, pax_count=1, segment_count=route.count("-"),
                                     http_status=sim.status((200, 94), (409, 6)), **common))
                t += sim.think(8, 90)
        return out

    return _campaigns(sim, budget, 25, 80, build)


# 5. Check-in API replay -------------------------------------------------------

def checkin_replay(sim: "Simulator", budget: int) -> List[Event]:
    """Reused boarding-pass tokens with impossible geo velocity close to departure.

    The victim's original token issuance is emitted as a *normal* event, so the
    replay is only detectable by correlating events that share a ``token_id``.
    """

    def build(sim: "Simulator", n: int) -> List[Event]:
        rng = sim.rng
        label, cid = "attack:checkin_replay", sim.new_campaign("checkin_replay")
        out: List[Event] = []
        t = sim.random_start(diurnal=False)
        attacks_emitted = 0
        while attacks_emitted < n:
            route, pnr, token = sim.pick_route(), sim.new_pnr(), sim.new_token()
            origin = route.split("-")[0]
            mins = rng.randint(60, 240)
            out.append(sim.event(t, "checkin", "get_boarding_pass", channel="mobile_app",
                                 ip_hash=sim.new_ip_hash(), session_id=sim.new_session(),
                                 pnr_ref=pnr, route=route, fare_class=sim.pick_fare(),
                                 token_id=token, geo=origin, mins_to_departure=mins,
                                 http_status=200, label=NORMAL_LABEL))
            replay_mins = rng.randint(5, min(mins - 1, 90))
            t2 = t + sim.think((mins - replay_mins) * 60 - 60, (mins - replay_mins) * 60)
            far = [a for a in AIRPORT_POOL if a != origin]
            for _ in range(min(n - attacks_emitted, rng.randint(3, 12))):
                out.append(sim.event(
                    t2, "checkin", rng.choice(("validate_token", "get_boarding_pass")),
                    channel=rng.choice(("kiosk", "web_api", "mobile_app")),
                    ip_hash=sim.new_ip_hash(), session_id=sim.new_session(), pnr_ref=pnr,
                    route=route, token_id=token, geo=rng.choice(far),
                    mins_to_departure=max(0, replay_mins), label=label, campaign_id=cid,
                    http_status=sim.status((200, 60), (409, 25), (401, 15))))
                attacks_emitted += 1
                step = sim.think(20, 240)
                t2 += step
                replay_mins -= int(step.total_seconds() // 60)
            t += sim.think(60, 900)
        return out

    return _campaigns(sim, budget, 20, 60, build)
