"""Synthetic reference data: routes, fare mix, airports, and latency baselines."""

# (route, weight). Multi-leg routes carry one segment per hop.
ROUTES = (
    ("JFK-LHR", 10), ("LAX-NRT", 7), ("ORD-FRA", 6), ("ATL-CDG", 6), ("DFW-LHR", 5),
    ("SFO-SIN", 5), ("JFK-CDG", 5), ("BOS-DUB", 4), ("MIA-MAD", 4), ("SEA-ICN", 4),
    ("IAD-AMS", 3), ("YYZ-LHR", 3), ("DEN-LAX", 3), ("JFK-LHR-DXB", 2),
    ("ORD-FRA-DEL", 2), ("LAX-SYD-AKL", 1),
)
POPULAR = ("JFK-LHR", "LAX-NRT", "ORD-FRA", "ATL-CDG")

# (fare class, weight): economy-heavy, like real demand.
FARE_MIX = (
    ("Y", 14), ("B", 10), ("M", 10), ("H", 8), ("K", 8), ("L", 7), ("Q", 6), ("V", 5),
    ("W", 4), ("J", 3), ("C", 2), ("D", 2), ("I", 1), ("F", 1), ("A", 1),
)

AIRPORT_POOL = (
    "JFK", "LHR", "LAX", "NRT", "ORD", "FRA", "ATL", "CDG", "DFW", "SFO", "SIN", "BOS",
    "DUB", "MIA", "MAD", "SEA", "ICN", "IAD", "AMS", "YYZ", "DEN", "DXB", "DEL", "SYD",
)

BASE_LATENCY_MS = {
    "search_availability": 220, "login": 90, "get_pnr": 70, "modify_pnr": 160,
    "cancel_pnr": 130, "hold_seat": 140, "release_seat": 80, "create_booking": 260,
    "add_ancillary": 110, "issue_ticket": 310, "void_ticket": 180, "reissue_ticket": 340,
    "refund_ticket": 290, "start_checkin": 120, "assign_seat": 100,
    "get_boarding_pass": 150, "validate_token": 45,
}
