"""AeroShield-PSS streaming anomaly detector and AWS WAF rule generator."""

from .scorer import Alert, Detector
from .waf import build_recommendations

__all__ = ["Alert", "Detector", "build_recommendations"]
