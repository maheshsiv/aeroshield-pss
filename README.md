# AeroShield-PSS

**Open, synthetic cyber-resilience benchmark for airline Passenger Service Systems (PSS).**

Airline PSS platforms (reservation, booking, ticketing, and check-in) are among the most exposed APIs in aviation. They're public-facing, high-volume, tied directly to revenue, and they run on deadlines no one can move: once a flight departs, its seat inventory, fares, and boarding passes are worthless. Attacks on them rarely look like classic web exploits. They look like *business-logic abuse*: bots that hold seats they never buy, refund loops that drain revenue, and replayed boarding passes minutes before departure.

Security teams and researchers have almost no public data to build or compare defenses against these threats. AeroShield-PSS fills that gap with:

- a **reproducible traffic simulator** that emits labeled, normalized PSS API events (normal traffic plus 5 attack families),
- *(roadmap)* a **detector** combining rules, ML anomaly scoring, and an LLM threat explainer that drafts AWS WAF rules,
- *(roadmap)* a **benchmark harness** that reports precision, recall, and detection latency.

> **100% synthetic.** No real airline, passenger, PNR, IP, or employer data or code is used anywhere in this project. All identifiers are generated (`SY`-prefixed PNRs, salted/hashed random IPs).

## Quick start

Requires Python 3.9+ and no third-party packages.

```bash
python -m simulator                 # 12,000+ labeled events -> data/events.jsonl, data/events.csv, data/summary.json
python -m simulator --events 100000 --seed 7 --attack-ratio 0.1
python -m simulator --attacks credential_stuffing checkin_replay --format jsonl
python -m unittest                  # run the test suite
```

The same `--seed` always produces the same dataset, so results can be cited and reproduced.

## The 5 v0.1 attack families

| # | Label | What it simulates | Key signals |
|---|-------|-------------------|-------------|
| 1 | `attack:seat_inventory_exhaustion` | Bot DoS: rapid seat-hold bursts on popular routes that never proceed to ticketing | sub-second `hold_seat` bursts, large party sizes, rising `409`/`429`, no `issue_ticket` |
| 2 | `attack:credential_stuffing` | High-velocity failed logins and PNR-lookup probes across rotating IPs/sessions | `401`/`404` floods, one-shot sessions, 30–200 rotating IP hashes |
| 3 | `attack:pnr_payload_tampering` | Manipulated fare classes, mismatched passenger/segment counts, malformed NDC/booking fields | invalid `fare_class`, `pax_count` ≤ 0 or 99+, `segment_count` ≠ route legs, malformed `pnr_ref`/`route` |
| 4 | `attack:ticket_refund_fraud` | Rapid void, reissue, and refund loops from an unusual agency/session | repeated ticketing actions on one PNR within minutes, unseen `agency_id` |
| 5 | `attack:checkin_replay` | Reused check-in tokens with impossible kiosk/geo velocity right before departure | same `token_id` across many IPs/airports, low `mins_to_departure` |

Normal traffic intentionally includes look-alike noise, such as abandoned seat holds, mistyped passwords, and legitimate agency voids and refunds, so single-field rules are not enough. Check-in replay can only be detected by correlating events: the victim's original boarding-pass issuance is labeled `normal`.

See [docs/threat-taxonomy.md](docs/threat-taxonomy.md) for detailed attack definitions, MITRE ATT&CK / OWASP API mappings, and detection hints.

## Event schema

Every simulated API call emits one flat, normalized event (JSONL and CSV share the same columns):

```json
{
  "event_id": "evt_001948",
  "timestamp": "2026-12-12T18:15:02.417Z",
  "module": "booking",
  "action": "hold_seat",
  "channel": "web_api",
  "ip_hash": "a9f3c2e81b0d4f6a",
  "session_id": "sess_008821",
  "pnr_ref": "SY84KQ",
  "route": "JFK-LHR",
  "fare_class": "Y",
  "http_status": 200,
  "latency_ms": 142,
  "label": "attack:seat_inventory_exhaustion",
  "campaign_id": "cmp_seat_001",
  "user_ref": null,
  "agency_id": null,
  "pax_count": 9,
  "segment_count": 1,
  "token_id": null,
  "geo": null,
  "mins_to_departure": null
}
```

| Field | Description |
|-------|-------------|
| `module` / `action` | `reservation` (search_availability, login, get_pnr, modify_pnr, cancel_pnr), `booking` (hold_seat, release_seat, create_booking, add_ancillary), `ticketing` (issue/void/reissue/refund_ticket), `checkin` (start_checkin, assign_seat, get_boarding_pass, validate_token) |
| `channel` | `web_api`, `mobile_app`, `ndc`, `gds`, `kiosk` |
| `label` | `normal` or `attack:<type>`, the ground truth for benchmarks |
| `campaign_id` | groups the events of one attack campaign, for campaign-level scoring (null for normal events) |
| extension fields | `user_ref`, `agency_id`, `pax_count`, `segment_count`, `token_id`, `geo`, `mins_to_departure`: null when not applicable |

Detectors **must not** use `label` or `campaign_id` as features.

## Architecture

```mermaid
flowchart LR
    subgraph sim[simulator/]
        N[Normal journeys<br/>booking - manage - check-in] --> S[Event stream<br/>JSONL / CSV]
        A[5 attack generators] --> S
    end
    S --> D[detector/<br/>rules + ML anomaly score]
    D --> L[LLM threat explainer]
    L --> W[AWS WAF rule drafts]
    S --> B[benchmarks/<br/>precision - recall - latency]
    D --> B
    J[java-client/<br/>Spring Boot filter] -.-> D
    AWS[aws/<br/>Kinesis + Lambda + Bedrock] -.-> D
```

## Repository layout

```
aeroshield-pss/
├── simulator/     # v0.1: synthetic normal traffic + 5 attack generators (Python, stdlib only)
├── tests/         # unit tests for schema, determinism, and attack signatures
├── detector/      # roadmap: rules + ML anomaly scorer + LLM explainer & AWS WAF rules
├── java-client/   # roadmap: optional Java SDK / Spring Boot filter
├── benchmarks/    # roadmap: labeled dataset generator + precision/recall/latency runner
├── aws/           # roadmap: optional SAM/Terraform (Lambda + Kinesis + Bedrock)
├── docs/          # threat taxonomy & architecture
├── LICENSE        # Apache-2.0
└── README.md
```

## Roadmap

- [x] **v0.1-alpha**: simulator, 5 attack families, 10k+ labeled events, single-command run
- [ ] **v0.2**: rule-based + isolation-forest detector with streaming scorer
- [ ] **v0.3**: benchmark runner (per-event and per-campaign precision/recall, time-to-detect)
- [ ] **v0.4**: LLM threat explainer + AWS WAF rule generation
- [ ] **v0.5**: Java/Spring Boot client filter, AWS deployment template, docker-compose

## License

[Apache-2.0](LICENSE). Contributions are welcome.
