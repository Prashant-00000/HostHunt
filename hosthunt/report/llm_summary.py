"""Optional Groq LLM incident summary (strictly off by default)."""

from __future__ import annotations

import json
import os
from typing import Any

import httpx

from hosthunt.models import Alert, Incident


def build_structured_incident_payload(incident: Incident, alerts: list[Alert]) -> dict[str, Any]:
    """Extract only structured incident facts for LLM summarization (never decides verdict)."""
    return {
        "title": incident.title,
        "verdict": incident.verdict,
        "score": incident.score,
        "score_reasons": [
            {"factor": r.factor, "points": r.points, "detail": r.detail}
            for r in incident.score_reasons
        ],
        "host": incident.host,
        "user": incident.user,
        "start_time": incident.start_time,
        "end_time": incident.end_time,
        "techniques": incident.techniques,
        "process_chain": incident.process_chain,
        "iocs": incident.iocs,
        "decoded_commands": incident.decoded_commands,
        "alerts": [
            {
                "timestamp": a.timestamp,
                "rule_title": a.rule_title,
                "severity": a.severity,
                "technique_id": a.technique_id,
                "image": a.image,
                "command_line": a.command_line,
            }
            for a in alerts
        ],
    }


def generate_groq_summary(
    incident: Incident,
    alerts: list[Alert],
    api_key: str | None = None,
    model: str | None = None,
    timeout: float = 15.0,
    client: httpx.Client | None = None,
) -> str | None:
    """Call Groq chat completions to summarize structured incident data in 3-4 sentences.

    Returns None if GROQ_API_KEY is unset or if the API request fails.
    """
    key = api_key if api_key is not None else os.getenv("GROQ_API_KEY", "")
    if not key:
        return None

    chosen_model = model or os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")
    payload = build_structured_incident_payload(incident, alerts)

    messages = [
        {
            "role": "system",
            "content": (
                "You are a senior MDR threat analyst. Write a concise 3-4 sentence plain-English "
                "executive summary based ONLY on the provided structured incident JSON. Do not invent "
                "facts, indicators, or hosts, and do not contradict the deterministic verdict."
            ),
        },
        {
            "role": "user",
            "content": json.dumps(payload, indent=2),
        },
    ]

    close_after = client is None
    http = client or httpx.Client(timeout=timeout)
    try:
        resp = http.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
            json={"model": chosen_model, "messages": messages, "temperature": 0.2, "max_tokens": 250},
        )
        resp.raise_for_status()
        data = resp.json()
        choices = data.get("choices") or []
        if not choices:
            return None
        content = (choices[0].get("message") or {}).get("content", "").strip()
        return content or None
    except (httpx.HTTPError, ValueError, KeyError, IndexError):
        return None
    finally:
        if close_after:
            http.close()
