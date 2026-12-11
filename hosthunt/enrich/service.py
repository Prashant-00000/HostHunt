"""Threat-intelligence enrichment coordinator with SQLite TTL caching."""

from __future__ import annotations

import os
from datetime import UTC, datetime

from hosthunt.config import HostHuntConfig
from hosthunt.enrich.providers import (
    AbuseIPDBProvider,
    MalwareBazaarProvider,
    OfflineMockProvider,
    ThreatIntelProvider,
    URLhausProvider,
    VirusTotalProvider,
)
from hosthunt.models import EnrichmentResult, ExtractedIOC
from hosthunt.storage import Storage

_VERDICT_PRIORITY = {"malicious": 4, "suspicious": 3, "clean": 2, "unknown": 1}


def build_default_providers(cfg: HostHuntConfig, force_offline: bool = False) -> list[ThreatIntelProvider]:
    """Select live providers when API keys are configured, else OfflineMockProvider."""
    if force_offline:
        return [OfflineMockProvider()]

    has_any_key = any(
        bool(os.getenv(var))
        for var in ("VT_API_KEY", "ABUSEIPDB_API_KEY", "MALWAREBAZAAR_API_KEY", "URLHAUS_AUTH_KEY")
    )
    if not has_any_key and cfg.raw.get("enrichment", {}).get("prefer_offline_when_no_keys", True):
        return [OfflineMockProvider()]

    providers: list[ThreatIntelProvider] = []
    if os.getenv("MALWAREBAZAAR_API_KEY"):
        providers.append(MalwareBazaarProvider(timeout=cfg.timeout_seconds))
    if os.getenv("URLHAUS_AUTH_KEY"):
        providers.append(URLhausProvider(timeout=cfg.timeout_seconds))
    if os.getenv("ABUSEIPDB_API_KEY"):
        providers.append(AbuseIPDBProvider(timeout=cfg.timeout_seconds))
    if os.getenv("VT_API_KEY"):
        providers.append(
            VirusTotalProvider(
                timeout=cfg.timeout_seconds,
                min_interval_seconds=cfg.vt_min_interval,
            )
        )
    if not providers:
        providers.append(OfflineMockProvider())
    return providers


class EnrichmentService:
    """Enriches IOCs across configured providers with TTL caching and error isolation."""

    def __init__(
        self,
        storage: Storage,
        providers: list[ThreatIntelProvider],
        cache_ttl_hours: float = 24.0,
    ) -> None:
        self.storage = storage
        self.providers = providers
        self.cache_ttl_hours = cache_ttl_hours

    @classmethod
    def from_config(
        cls,
        storage: Storage,
        cfg: HostHuntConfig,
        force_offline: bool = False,
    ) -> EnrichmentService:
        providers = build_default_providers(cfg, force_offline=force_offline)
        return cls(storage=storage, providers=providers, cache_ttl_hours=cfg.cache_ttl_hours)

    def enrich_ioc(self, ioc_type: str, value: str) -> EnrichmentResult:
        """Enrich a single IOC, returning cached results if fresh."""
        t = ioc_type.lower()
        cached = self.storage.get_cached_enrichment(t, value, ttl_hours=self.cache_ttl_hours)
        if cached is not None:
            return cached

        results: list[EnrichmentResult] = []
        errors: list[str] = []
        for provider in self.providers:
            if not provider.supports(t):
                continue
            try:
                res = provider.lookup(t, value)
                results.append(res)
            except Exception as exc:  # noqa: BLE001 — isolate third-party provider failures
                errors.append(f"{provider.name}: {exc}")

        if results:
            best = max(results, key=lambda r: _VERDICT_PRIORITY.get(r.verdict, 0))
            best.checked_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        else:
            reason = f"Provider errors ({'; '.join(errors)})" if errors else "No applicable threat-intel provider"
            best = EnrichmentResult(
                ioc_type=t,
                value=value,
                verdict="unknown",
                source="enrichment_fallback",
                reason=reason,
                checked_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            )

        self.storage.save_enrichment(best)
        return best

    def enrich_many(self, iocs: list[ExtractedIOC]) -> list[EnrichmentResult]:
        """Deduplicate by (ioc_type, value) and enrich all IOCs."""
        seen: set[tuple[str, str]] = set()
        results: list[EnrichmentResult] = []
        for ioc in iocs:
            key = (ioc.ioc_type.lower(), ioc.value)
            if key in seen:
                continue
            seen.add(key)
            results.append(self.enrich_ioc(ioc.ioc_type, ioc.value))
        return results
