# AeroShield-PSS Threat Taxonomy (v0.1)

Each attack family below is modeled by a generator in `simulator/attacks.py`. Mappings are indicative and meant to orient readers; they are not formal classifications.

## 1. Seat-Inventory Exhaustion (Bot DoS)

- **Label:** `attack:seat_inventory_exhaustion`
- **Goal:** Deny inventory to real customers, or manipulate fares, by holding seats that are never paid for.
- **Simulated behavior:** 120–400 `booking/hold_seat` calls per campaign on 1–3 popular routes, with a mean gap of 0.4 s from 3–12 IP hashes. Party sizes are 4, 6, or 9. Sessions rotate frequently. `409 Conflict` responses grow as inventory runs out and `429` appears from rate limiting. Latency rises under load. Campaigns never reach `issue_ticket`.
- **Benign look-alikes:** abandoned carts (~22% of normal bookings hold without ticketing).
- **Mappings:** OWASP API6:2023 (Unrestricted Access to Sensitive Business Flows), OWASP Automated Threats OAT-021 (Denial of Inventory), MITRE ATT&CK T1499.003.
- **Detection hints:** hold-to-ticket ratio per IP, session, or route; hold velocity; party-size distribution.

## 2. Credential Stuffing

- **Label:** `attack:credential_stuffing`
- **Goal:** Take over loyalty or manage-booking accounts and harvest PNR data.
- **Simulated behavior:** 150–500 events per campaign, with a mean gap of 0.25 s and 30–200 rotating IP hashes. Every event uses a new session. 75% are `reservation/login` calls (~90% `401`), and 25% are `reservation/get_pnr` probes (~88% `404`). A few attempts succeed.
- **Benign look-alikes:** occasional password typos followed by a successful login in the same session.
- **Mappings:** OWASP API2:2023 (Broken Authentication), OAT-008 (Credential Stuffing), MITRE ATT&CK T1110.004.
- **Detection hints:** global failure-rate spikes, single-event sessions, number of distinct users per IP.

## 3. PNR / Booking Payload Tampering

- **Label:** `attack:pnr_payload_tampering`
- **Goal:** Obtain fares, seats, or services the attacker didn't pay for, or probe for injection and parser bugs in NDC/booking APIs.
- **Simulated behavior:** 20–80 events per campaign through `ndc` or `web_api`, mixing `create_booking`, `modify_pnr`, `hold_seat`, and `issue_ticket`. Each event applies 1–2 tamperings:
  - invalid `fare_class` (`Z`, `YY`, empty, `J*`, `F'`, lowercase)
  - impossible `pax_count` (0, -1, 99, 250)
  - `segment_count` inconsistent with the route's legs
  - malformed `pnr_ref` (lowercase, wrong length, `'--`, `%00`)
  - malformed `route` (`JFK-JFK`, `XXX-LHR`, trailing or double hyphen)

  About 25% of tampered requests get a `200` (they slipped past validation).
- **Mappings:** OWASP API3:2023 (Broken Object Property Level Authorization), API8:2023 (Security Misconfiguration), CWE-20 (Improper Input Validation).
- **Detection hints:** schema and consistency validation; the share of `4xx` responses per session.

## 4. Ticket Reissue / Refund Fraud

- **Label:** `attack:ticket_refund_fraud`
- **Goal:** Extract value through refund or exchange arbitrage, typically by a compromised or rogue agency.
- **Simulated behavior:** a previously unseen `agency_id` (`agy_9xx`, while normal agencies are `agy_100`–`agy_160`) on `ndc` or `gds` from a single session. For each PNR it runs `issue_ticket`, then 2–4 rounds of void or reissue, then `refund_ticket`, with 8–90 s between steps. Fares skew premium.
- **Benign look-alikes:** legitimate same-day agency voids (~4% of agency bookings) and customer cancel-plus-refund flows.
- **Mappings:** OWASP API6:2023, OAT-012 (Cashing Out), MITRE ATT&CK T1657 (Financial Theft).
- **Detection hints:** count of ticketing actions per PNR in a time window; agency novelty; the refund-to-issue ratio per agency.

## 5. Check-In API Replay

- **Label:** `attack:checkin_replay`
- **Goal:** Use a stolen or shared boarding-pass token to board, or resell access to it.
- **Simulated behavior:** the victim's legitimate `get_boarding_pass` event (labeled `normal`) is followed, close to departure (5–90 min), by 3–12 `validate_token` or `get_boarding_pass` calls. These reuse the same `token_id` from different IP hashes and airports far from the origin. Roughly 60% are accepted.
- **Benign look-alikes:** a single gate scan of a token at the origin airport.
- **Mappings:** OWASP API2:2023, CWE-294 (Authentication Bypass by Capture-replay), MITRE ATT&CK T1550.
- **Detection hints:** stateful token-use counts; geo velocity per token; time to departure.

## Benchmark guidance

- Score at the **event** level, using `label`, and at the **campaign** level, where a campaign counts as detected if any of its events is flagged before the campaign's last event.
- Report **time-to-detect**: the time from a campaign's first event to its first flagged event.
- Fix `--seed` values and report them alongside results.
