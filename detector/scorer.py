"""Hybrid streaming anomaly detector and benchmark metrics evaluator."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from simulator.schema import ATTACK_TYPES, NORMAL_LABEL, Event

from .rules import StreamingRuleEngine


@dataclass
class Alert:
    event_id: str
    timestamp: str
    module: str
    action: str
    ip_hash: str
    pnr_ref: Optional[str]
    predicted_label: str
    risk_score: float
    reasons: List[str]
    actual_label: Optional[str] = None
    campaign_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "module": self.module,
            "action": self.action,
            "ip_hash": self.ip_hash,
            "pnr_ref": self.pnr_ref,
            "predicted_label": self.predicted_label,
            "risk_score": round(self.risk_score, 3),
            "reasons": self.reasons,
            "actual_label": self.actual_label,
            "campaign_id": self.campaign_id,
        }


class Detector:
    """Streaming detector combining stateful PSS rules + online statistical scoring."""

    def __init__(self, threshold: float = 0.60) -> None:
        self.threshold = threshold
        self.rules = StreamingRuleEngine()
        # Running latency mean/count per action for lightweight online anomaly boost
        self._lat_sum: Dict[str, float] = defaultdict(float)
        self._lat_n: Dict[str, int] = defaultdict(int)

    def score_event(self, e: Event) -> Optional[Alert]:
        hits = self.rules.evaluate(e)

        # Lightweight online latency anomaly boost (never triggers alone, only strengthens hits)
        n = self._lat_n[e.action]
        avg_lat = (self._lat_sum[e.action] / n) if n >= 20 else None
        self._lat_sum[e.action] += e.latency_ms
        self._lat_n[e.action] = n + 1

        if not hits:
            return None

        best = max(hits, key=lambda h: h.score)
        score = best.score
        reasons = [h.reason for h in hits]
        if avg_lat and e.latency_ms > avg_lat * 2.5:
            score = min(0.99, score + 0.04)
            reasons.append(f"elevated latency ({e.latency_ms}ms vs avg {int(avg_lat)}ms)")

        if score < self.threshold:
            return None

        d = e.to_dict()
        return Alert(
            event_id=e.event_id,
            timestamp=d["timestamp"],
            module=e.module,
            action=e.action,
            ip_hash=e.ip_hash,
            pnr_ref=e.pnr_ref,
            predicted_label=f"attack:{best.attack_type}",
            risk_score=score,
            reasons=reasons,
            actual_label=e.label,
            campaign_id=e.campaign_id,
        )

    def evaluate_stream(self, events: List[Event]) -> Dict[str, Any]:
        """Run detection over a time-ordered event stream and compute benchmark metrics."""
        alerts: List[Alert] = []
        tp = fp = fn = tn = 0
        per_attack: Dict[str, Dict[str, int]] = {
            f"attack:{a}": {"tp": 0, "fp": 0, "fn": 0} for a in ATTACK_TYPES
        }

        campaign_start: Dict[str, float] = {}
        campaign_detected_at: Dict[str, float] = {}

        for e in events:
            if e.campaign_id and e.campaign_id not in campaign_start:
                campaign_start[e.campaign_id] = e.timestamp.timestamp()

            alert = self.score_event(e)
            is_actual_attack = e.label != NORMAL_LABEL

            if alert is not None:
                alerts.append(alert)
                if is_actual_attack:
                    tp += 1
                    if e.campaign_id and e.campaign_id not in campaign_detected_at:
                        campaign_detected_at[e.campaign_id] = e.timestamp.timestamp()
                    if alert.predicted_label == e.label:
                        per_attack[e.label]["tp"] += 1
                    else:
                        per_attack[e.label]["fn"] += 1
                        per_attack[alert.predicted_label]["fp"] += 1
                else:
                    fp += 1
                    per_attack[alert.predicted_label]["fp"] += 1
            else:
                if is_actual_attack:
                    fn += 1
                    per_attack[e.label]["fn"] += 1
                else:
                    tn += 1

        precision = tp / (tp + fp) if (tp + fp) else 1.0
        recall = tp / (tp + fn) if (tp + fn) else 1.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0

        ttd_list = sorted(
            campaign_detected_at[cid] - campaign_start[cid]
            for cid in campaign_detected_at
            if cid in campaign_start
        )
        median_ttd_s = round(ttd_list[len(ttd_list) // 2], 2) if ttd_list else None

        by_attack_metrics = {}
        for lbl, c in per_attack.items():
            p = c["tp"] / (c["tp"] + c["fp"]) if (c["tp"] + c["fp"]) else 1.0
            r = c["tp"] / (c["tp"] + c["fn"]) if (c["tp"] + c["fn"]) else 1.0
            f = (2 * p * r / (p + r)) if (p + r) else 0.0
            by_attack_metrics[lbl] = {
                "tp": c["tp"], "fp": c["fp"], "fn": c["fn"],
                "precision": round(p, 4), "recall": round(r, 4), "f1": round(f, 4),
            }

        alert_counts = Counter(a.predicted_label for a in alerts)

        return {
            "total_events": len(events),
            "total_alerts": len(alerts),
            "metrics": {
                "tp": tp, "fp": fp, "fn": fn, "tn": tn,
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "f1": round(f1, 4),
                "fpr": round(fpr, 4),
                "campaigns_total": len(campaign_start),
                "campaigns_detected": len(campaign_detected_at),
                "campaign_recall": round(len(campaign_detected_at) / len(campaign_start), 4) if campaign_start else 1.0,
                "median_ttd_seconds": median_ttd_s,
            },
            "by_attack": by_attack_metrics,
            "alert_counts": dict(sorted(alert_counts.items())),
            "alerts": [a.to_dict() for a in alerts],
        }
