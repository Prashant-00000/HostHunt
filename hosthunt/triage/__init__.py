"""Alert correlation, explainable incident scoring, and triage verdicts."""

from hosthunt.triage.correlator import correlate_alerts
from hosthunt.triage.scorer import score_incident, triage_incidents

__all__ = [
    "correlate_alerts",
    "score_incident",
    "triage_incidents",
]
