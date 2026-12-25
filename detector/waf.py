"""Threat explainer and AWS WAFv2 JSON rule draft generator."""

from __future__ import annotations

from typing import Any, Dict, List

_PLAYBOOKS: Dict[str, Dict[str, Any]] = {
    "attack:seat_inventory_exhaustion": {
        "title": "Seat-Inventory Exhaustion (Bot DoS)",
        "impact": "Locks unsold seats on high-demand routes, blocking legitimate bookings and distorting fare classes.",
        "mitigation": "Rate-limit /booking/hold_seat per IP/session, require CAPTCHA or device attestation on large party holds, and shorten unpaid hold TTLs.",
        "waf_rule": {
            "Name": "AeroShield-RateLimit-SeatHold",
            "Priority": 10,
            "Action": {"Block": {"CustomResponse": {"ResponseCode": 429}}},
            "Statement": {
                "RateBasedStatement": {
                    "Limit": 100,
                    "AggregateKeyType": "IP",
                    "ScopeDownStatement": {
                        "ByteMatchStatement": {
                            "SearchString": "/booking/hold_seat",
                            "FieldToMatch": {"UriPath": {}},
                            "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}],
                            "PositionalConstraint": "CONTAINS",
                        }
                    },
                }
            },
            "VisibilityConfig": {
                "SampledRequestsEnabled": True,
                "CloudWatchMetricsEnabled": True,
                "MetricName": "AeroShieldSeatHoldRateLimit",
            },
        },
    },
    "attack:credential_stuffing": {
        "title": "Credential Stuffing & PNR Enumeration",
        "impact": "Account takeover of loyalty profiles and unauthorized harvesting of passenger PNR records.",
        "mitigation": "Enforce strict rate limits on /reservation/login and /reservation/get_pnr, enable AWS WAF Account Takeover Prevention (ATP), and require MFA on anomalous logins.",
        "waf_rule": {
            "Name": "AeroShield-RateLimit-AuthAndPNR",
            "Priority": 20,
            "Action": {"Challenge": {}},
            "Statement": {
                "RateBasedStatement": {
                    "Limit": 100,
                    "AggregateKeyType": "IP",
                    "ScopeDownStatement": {
                        "OrStatement": {
                            "Statements": [
                                {
                                    "ByteMatchStatement": {
                                        "SearchString": "/reservation/login",
                                        "FieldToMatch": {"UriPath": {}},
                                        "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}],
                                        "PositionalConstraint": "CONTAINS",
                                    }
                                },
                                {
                                    "ByteMatchStatement": {
                                        "SearchString": "/reservation/get_pnr",
                                        "FieldToMatch": {"UriPath": {}},
                                        "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}],
                                        "PositionalConstraint": "CONTAINS",
                                    }
                                },
                            ]
                        }
                    },
                }
            },
            "VisibilityConfig": {
                "SampledRequestsEnabled": True,
                "CloudWatchMetricsEnabled": True,
                "MetricName": "AeroShieldAuthStuffingChallenge",
            },
        },
    },
    "attack:pnr_payload_tampering": {
        "title": "PNR / Booking Payload Tampering",
        "impact": "Fare-class manipulation, passenger/segment count bypasses, or parser/injection flaws in NDC and booking APIs.",
        "mitigation": "Enforce strict JSON schema validation at API Gateway/WAF, reject non-whitelisted fare classes and malformed PNRs, and block SQLi/null-byte patterns.",
        "waf_rule": {
            "Name": "AeroShield-Block-MalformedPNRPayload",
            "Priority": 30,
            "Action": {"Block": {}},
            "Statement": {
                "RegexMatchStatement": {
                    "RegexString": "(?:'--|%00|XXX-[A-Z]{3}|\"pax_count\"\\s*:\\s*(?:0|-|[1-9][0-9]{1,}))",
                    "FieldToMatch": {"Body": {"OversizeHandling": "CONTINUE"}},
                    "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
                }
            },
            "VisibilityConfig": {
                "SampledRequestsEnabled": True,
                "CloudWatchMetricsEnabled": True,
                "MetricName": "AeroShieldPNRTamperingBlock",
            },
        },
    },
    "attack:ticket_refund_fraud": {
        "title": "Ticket Reissue / Refund Fraud",
        "impact": "Direct revenue leakage through rapid void, reissue, and refund arbitrage from rogue or compromised agency credentials.",
        "mitigation": "Throttle ticketing mutations per agency_id and per PNR, require step-up approval for newly seen agencies, and alert revenue-integrity teams.",
        "waf_rule": {
            "Name": "AeroShield-RateLimit-TicketingLoops",
            "Priority": 40,
            "Action": {"Count": {}},
            "Statement": {
                "RateBasedStatement": {
                    "Limit": 100,
                    "AggregateKeyType": "CUSTOM_KEYS",
                    "CustomKeys": [{"Header": {"Name": "x-agency-id", "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}]}}],
                    "ScopeDownStatement": {
                        "ByteMatchStatement": {
                            "SearchString": "/ticketing/",
                            "FieldToMatch": {"UriPath": {}},
                            "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}],
                            "PositionalConstraint": "CONTAINS",
                        }
                    },
                }
            },
            "VisibilityConfig": {
                "SampledRequestsEnabled": True,
                "CloudWatchMetricsEnabled": True,
                "MetricName": "AeroShieldTicketingFraudMonitor",
            },
        },
    },
    "attack:checkin_replay": {
        "title": "Check-In API Token Replay",
        "impact": "Unauthorized boarding-pass reuse across impossible airport geographies minutes before departure.",
        "mitigation": "Bind check-in tokens to device/kiosk fingerprints, enforce single-use or short-lived nonce validation, and block cross-airport token reuse.",
        "waf_rule": {
            "Name": "AeroShield-RateLimit-CheckinToken",
            "Priority": 50,
            "Action": {"Block": {}},
            "Statement": {
                "RateBasedStatement": {
                    "Limit": 100,
                    "AggregateKeyType": "CUSTOM_KEYS",
                    "CustomKeys": [{"Header": {"Name": "x-checkin-token", "TextTransformations": [{"Priority": 0, "Type": "NONE"}]}}],
                    "ScopeDownStatement": {
                        "ByteMatchStatement": {
                            "SearchString": "/checkin/",
                            "FieldToMatch": {"UriPath": {}},
                            "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}],
                            "PositionalConstraint": "CONTAINS",
                        }
                    },
                }
            },
            "VisibilityConfig": {
                "SampledRequestsEnabled": True,
                "CloudWatchMetricsEnabled": True,
                "MetricName": "AeroShieldCheckinReplayBlock",
            },
        },
    },
}


def build_recommendations(alert_counts: Dict[str, int]) -> List[Dict[str, Any]]:
    """Return threat explanations + AWS WAFv2 rule drafts for every detected attack type."""
    recs = []
    for label, count in sorted(alert_counts.items(), key=lambda kv: -kv[1]):
        pb = _PLAYBOOKS.get(label)
        if not pb or count <= 0:
            continue
        recs.append({
            "label": label,
            "alert_count": count,
            "title": pb["title"],
            "impact": pb["impact"],
            "mitigation": pb["mitigation"],
            "waf_rule": pb["waf_rule"],
        })
    return recs
