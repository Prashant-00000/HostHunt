"""Threat-intelligence provider implementations (online + offline mock)."""

from __future__ import annotations

import base64
import os
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import Any, ClassVar

import httpx

from hosthunt.models import EnrichmentResult


class ThreatIntelProvider(ABC):
    """Abstract interface for IOC threat intelligence enrichment."""

    name: str
    supported_types: ClassVar[set[str]]

    def supports(self, ioc_type: str) -> bool:
        return ioc_type.lower() in self.supported_types

    @abstractmethod
    def lookup(self, ioc_type: str, value: str) -> EnrichmentResult:
        """Query the provider for one indicator and return an EnrichmentResult."""


class OfflineMockProvider(ThreatIntelProvider):
    """Deterministic offline provider used in tests and when no API keys are set."""

    name = "offline_mock"
    supported_types: ClassVar[set[str]] = {"md5", "sha1", "sha256", "ip", "domain", "url"}

    def __init__(self, extra_records: dict[tuple[str, str], tuple[str, str]] | None = None) -> None:
        # Built-in sample knowledge base for offline demos & unit tests
        self._records: dict[tuple[str, str], tuple[str, str]] = {
            # EICAR test file hashes
            ("md5", "44d88612fea8a8f36de82e1278abb02f"): ("malicious", "Known EICAR test signature"),
            ("sha1", "3395856ce81f2b7382dee72602f798b642f14140"): ("malicious", "Known EICAR test signature"),
            ("sha256", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"): (
                "malicious",
                "Known EICAR test signature",
            ),
            # Sample malicious C2 indicators for offline portfolio testing
            ("ip", "185.220.101.45"): ("malicious", "Sample C2 / high-confidence Tor exit indicator"),
            ("ip", "45.155.205.91"): ("malicious", "Sample staged payload server"),
            ("domain", "evil-c2.example.com"): ("malicious", "Sample malicious C2 domain"),
            ("domain", "update-cdn.bad-actor.test"): ("suspicious", "Newly registered phishing domain"),
            ("url", "http://evil-c2.example.com/payload.ps1"): ("malicious", "Known malicious PowerShell stager URL"),
            # Known clean baselines
            ("ip", "8.8.8.8"): ("clean", "Google Public DNS"),
            ("ip", "1.1.1.1"): ("clean", "Cloudflare Public DNS"),
            ("domain", "microsoft.com"): ("clean", "Microsoft official domain"),
            ("domain", "github.com"): ("clean", "GitHub official domain"),
        }
        if extra_records:
            for (t, v), verdict_reason in extra_records.items():
                self._records[(t.lower(), v.lower())] = verdict_reason

    def lookup(self, ioc_type: str, value: str) -> EnrichmentResult:
        t = ioc_type.lower()
        key = (t, value.lower() if t != "url" else value)
        if key not in self._records and t == "url":
            key = (t, value.lower())
        if key in self._records:
            verdict, reason = self._records[key]
            return EnrichmentResult(ioc_type=t, value=value, verdict=verdict, source=self.name, reason=reason)
        return EnrichmentResult(
            ioc_type=t,
            value=value,
            verdict="unknown",
            source=self.name,
            reason="Not present in offline threat-intel dataset",
        )


class MalwareBazaarProvider(ThreatIntelProvider):
    """Abuse.ch MalwareBazaar hash lookup provider."""

    name = "malwarebazaar"
    supported_types: ClassVar[set[str]] = {"md5", "sha1", "sha256"}

    def __init__(
        self,
        api_key: str | None = None,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("MALWAREBAZAAR_API_KEY", "")
        self.timeout = timeout
        self._client = client

    def lookup(self, ioc_type: str, value: str) -> EnrichmentResult:
        headers: dict[str, str] = {}
        if self.api_key:
            headers["Auth-Key"] = self.api_key

        close_after = self._client is None
        client = self._client or httpx.Client(timeout=self.timeout)
        try:
            resp = client.post(
                "https://mb-api.abuse.ch/api/v1/",
                data={"query": "get_info", "hash": value},
                headers=headers,
            )
            resp.raise_for_status()
            payload: dict[str, Any] = resp.json()
        finally:
            if close_after:
                client.close()

        status = payload.get("query_status")
        if status == "ok":
            items = payload.get("data") or []
            sig = items[0].get("signature") if items and isinstance(items[0], dict) else None
            reason = f"MalwareBazaar match ({sig})" if sig else "MalwareBazaar malware sample match"
            return EnrichmentResult(ioc_type=ioc_type, value=value, verdict="malicious", source=self.name, reason=reason)
        if status in ("hash_not_found", "illegal_hash", "no_results"):
            return EnrichmentResult(
                ioc_type=ioc_type, value=value, verdict="unknown", source=self.name, reason=f"MalwareBazaar: {status}"
            )
        return EnrichmentResult(
            ioc_type=ioc_type, value=value, verdict="unknown", source=self.name, reason=f"MalwareBazaar status: {status}"
        )


class URLhausProvider(ThreatIntelProvider):
    """Abuse.ch URLhaus URL and domain lookup provider."""

    name = "urlhaus"
    supported_types: ClassVar[set[str]] = {"url", "domain"}

    def __init__(
        self,
        auth_key: str | None = None,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.auth_key = auth_key if auth_key is not None else os.getenv("URLHAUS_AUTH_KEY", "")
        self.timeout = timeout
        self._client = client

    def lookup(self, ioc_type: str, value: str) -> EnrichmentResult:
        headers: dict[str, str] = {}
        if self.auth_key:
            headers["Auth-Key"] = self.auth_key

        if ioc_type == "url":
            endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
            data = {"url": value}
        else:
            endpoint = "https://urlhaus-api.abuse.ch/v1/host/"
            data = {"host": value}

        close_after = self._client is None
        client = self._client or httpx.Client(timeout=self.timeout)
        try:
            resp = client.post(endpoint, data=data, headers=headers)
            resp.raise_for_status()
            payload: dict[str, Any] = resp.json()
        finally:
            if close_after:
                client.close()

        status = payload.get("query_status")
        if status == "ok":
            threat = payload.get("threat") or "malware distribution"
            if ioc_type == "url":
                url_status = str(payload.get("url_status") or "").lower()
                verdict = "malicious" if url_status == "online" else "suspicious"
                return EnrichmentResult(
                    ioc_type=ioc_type,
                    value=value,
                    verdict=verdict,
                    source=self.name,
                    reason=f"URLhaus ({url_status or 'listed'}): {threat}",
                )
            urls_count = payload.get("url_count") or len(payload.get("urls") or [])
            verdict = "malicious" if int(urls_count or 0) > 0 else "suspicious"
            return EnrichmentResult(
                ioc_type=ioc_type,
                value=value,
                verdict=verdict,
                source=self.name,
                reason=f"URLhaus host listed ({urls_count} malicious URLs)",
            )

        return EnrichmentResult(
            ioc_type=ioc_type,
            value=value,
            verdict="unknown",
            source=self.name,
            reason=f"URLhaus: {status or 'no_results'}",
        )


class AbuseIPDBProvider(ThreatIntelProvider):
    """AbuseIPDB IP reputation provider (requires ABUSEIPDB_API_KEY)."""

    name = "abuseipdb"
    supported_types: ClassVar[set[str]] = {"ip"}

    def __init__(
        self,
        api_key: str | None = None,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("ABUSEIPDB_API_KEY", "")
        self.timeout = timeout
        self._client = client

    def lookup(self, ioc_type: str, value: str) -> EnrichmentResult:
        if not self.api_key:
            return EnrichmentResult(
                ioc_type=ioc_type,
                value=value,
                verdict="unknown",
                source=self.name,
                reason="ABUSEIPDB_API_KEY not configured",
            )

        close_after = self._client is None
        client = self._client or httpx.Client(timeout=self.timeout)
        try:
            resp = client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": value, "maxAgeInDays": 90},
                headers={"Key": self.api_key, "Accept": "application/json"},
            )
            resp.raise_for_status()
            data = resp.json().get("data") or {}
        finally:
            if close_after:
                client.close()

        conf = int(data.get("abuseConfidenceScore") or 0)
        reports = int(data.get("totalReports") or 0)
        if conf >= 75:
            verdict = "malicious"
        elif conf >= 25:
            verdict = "suspicious"
        elif reports == 0 and conf == 0:
            verdict = "clean"
        else:
            verdict = "clean"
        return EnrichmentResult(
            ioc_type=ioc_type,
            value=value,
            verdict=verdict,
            source=self.name,
            reason=f"AbuseIPDB confidence {conf}% ({reports} reports)",
        )


class VirusTotalProvider(ThreatIntelProvider):
    """VirusTotal v3 multi-type lookup with free-tier rate limiting (requires VT_API_KEY)."""

    name = "virustotal"
    supported_types: ClassVar[set[str]] = {"md5", "sha1", "sha256", "ip", "domain", "url"}

    def __init__(
        self,
        api_key: str | None = None,
        timeout: float = 10.0,
        min_interval_seconds: float = 15.5,
        client: httpx.Client | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("VT_API_KEY", "")
        self.timeout = timeout
        self.min_interval_seconds = min_interval_seconds
        self._client = client
        self._sleep = sleep_fn
        self._clock = clock_fn
        self._last_call: float | None = None

    def _respect_rate_limit(self) -> None:
        if self._last_call is not None and self.min_interval_seconds > 0:
            elapsed = self._clock() - self._last_call
            if elapsed < self.min_interval_seconds:
                self._sleep(self.min_interval_seconds - elapsed)
        self._last_call = self._clock()

    def _endpoint_for(self, ioc_type: str, value: str) -> str:
        t = ioc_type.lower()
        if t in {"md5", "sha1", "sha256"}:
            return f"https://www.virustotal.com/api/v3/files/{value}"
        if t == "ip":
            return f"https://www.virustotal.com/api/v3/ip_addresses/{value}"
        if t == "domain":
            return f"https://www.virustotal.com/api/v3/domains/{value}"
        if t == "url":
            encoded = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")
            return f"https://www.virustotal.com/api/v3/urls/{encoded}"
        raise ValueError(f"Unsupported VT IOC type: {ioc_type}")

    def lookup(self, ioc_type: str, value: str) -> EnrichmentResult:
        if not self.api_key:
            return EnrichmentResult(
                ioc_type=ioc_type,
                value=value,
                verdict="unknown",
                source=self.name,
                reason="VT_API_KEY not configured",
            )

        self._respect_rate_limit()
        url = self._endpoint_for(ioc_type, value)

        close_after = self._client is None
        client = self._client or httpx.Client(timeout=self.timeout)
        try:
            resp = client.get(url, headers={"x-apikey": self.api_key})
            if resp.status_code == 404:
                return EnrichmentResult(
                    ioc_type=ioc_type,
                    value=value,
                    verdict="unknown",
                    source=self.name,
                    reason="Not found in VirusTotal",
                )
            resp.raise_for_status()
            payload = resp.json()
        finally:
            if close_after:
                client.close()

        stats = (payload.get("data") or {}).get("attributes", {}).get("last_analysis_stats") or {}
        mal = int(stats.get("malicious") or 0)
        susp = int(stats.get("suspicious") or 0)
        harmless = int(stats.get("harmless") or 0)
        undetected = int(stats.get("undetected") or 0)

        if mal >= 3:
            verdict = "malicious"
        elif mal >= 1 or susp >= 2:
            verdict = "suspicious"
        elif harmless + undetected > 0:
            verdict = "clean"
        else:
            verdict = "unknown"

        return EnrichmentResult(
            ioc_type=ioc_type,
            value=value,
            verdict=verdict,
            source=self.name,
            reason=f"VirusTotal detections: {mal} malicious, {susp} suspicious",
        )
