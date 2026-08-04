"""Async threat intelligence API integrations.

Integrates with:
- VirusTotal v3  — API key in VT_API_KEY env var
- URLScan.io     — API key in URLSCAN_API_KEY env var

Both integrations are optional. If the env var is missing, they are skipped
gracefully (return None) and the scorer redistributes their weight.
"""

from __future__ import annotations

import os
from typing import Optional
from urllib.parse import quote

import httpx

TIMEOUT = 5.0  # seconds for each API call


# ---------------------------------------------------------------------------
# Lazy-load helper — reads env at call time, not import time
# ---------------------------------------------------------------------------

def _get_api_key(name: str) -> str:
    """Read an API key from environment variables (lazy, not cached)."""
    return os.getenv(name, "").strip()


# ---------------------------------------------------------------------------
# Result container
# ---------------------------------------------------------------------------

class _APIResult:
    """Internal result from a threat intelligence API query."""

    __slots__ = ("name", "score", "details")

    def __init__(self, name: str, score: float, details: list[str]) -> None:
        self.name = name
        self.score = score
        self.details = details


# ---------------------------------------------------------------------------
# API client
# ---------------------------------------------------------------------------

class ThreatAPIs:
    """Async threat intelligence lookups — gracefully degrades without keys."""

    def __init__(self, client: Optional[httpx.AsyncClient] = None) -> None:
        self._client = client

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is not None:
            return self._client
        return httpx.AsyncClient(timeout=TIMEOUT)

    async def query_virustotal(self, url: str) -> Optional[_APIResult]:
        """Query the VirusTotal v3 API for a URL's analysis stats."""
        api_key = _get_api_key("VT_API_KEY")
        if not api_key:
            return None

        url_id = quote(url, safe="")
        try:
            client = await self._get_client()
            resp = await client.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers={"x-apikey": api_key, "Accept": "application/json"},
            )

            if resp.status_code == 404:
                return _APIResult(
                    name="VirusTotal",
                    score=0.0,
                    details=["URL not yet scanned by VirusTotal"],
                )
            resp.raise_for_status()
            data = resp.json()
            stats = (
                data.get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )

            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            total_engines = sum(stats.values()) or 1

            score = ((malicious * 100) + (suspicious * 50)) / total_engines
            return _APIResult(
                name="VirusTotal",
                score=round(min(score, 100.0), 1),
                details=[
                    f"{malicious}/{total_engines} engines flagged malicious",
                    f"{suspicious}/{total_engines} engines flagged suspicious",
                ],
            )
        except Exception as exc:
            return _APIResult(
                name="VirusTotal",
                score=0.0,
                details=[f"API query failed: {str(exc)}"],
            )

    async def query_urlscan(self, url: str) -> Optional[_APIResult]:
        """Submit a URL to URLScan.io and retrieve the verdict."""
        api_key = _get_api_key("URLSCAN_API_KEY")
        if not api_key:
            return None

        try:
            client = await self._get_client()
            submit = await client.post(
                "https://urlscan.io/api/v1/scan/",
                json={"url": url, "visibility": "unlisted"},
                headers={"API-Key": api_key},
            )
            if submit.status_code not in (200, 201):
                return _APIResult(
                    name="URLScan.io",
                    score=0.0,
                    details=[f"Scan submission failed (HTTP {submit.status_code})"],
                )

            uuid = submit.json().get("uuid", "")
            if not uuid:
                return _APIResult(
                    name="URLScan.io",
                    score=0.0,
                    details=["No UUID returned from URLScan.io"],
                )

            result = await client.get(
                f"https://urlscan.io/api/v1/result/{uuid}/",
                timeout=15.0,
            )
            if result.status_code != 200:
                return _APIResult(
                    name="URLScan.io",
                    score=0.0,
                    details=["Scan pending — results not yet available"],
                )

            data = result.json()
            verdicts = data.get("verdicts", {})
            overall = verdicts.get("overall", {})
            malicious_flag = overall.get("malicious", False)
            score_val = overall.get("score", 0)

            if malicious_flag:
                score = 80.0
            elif score_val > 0:
                score = min(float(score_val), 80.0)
            else:
                score = 0.0

            return _APIResult(
                name="URLScan.io",
                score=round(score, 1),
                details=[
                    f"Verdict: {'malicious' if malicious_flag else 'clean'}",
                    f"Score: {score_val}",
                ],
            )
        except Exception as exc:
            return _APIResult(
                name="URLScan.io",
                score=0.0,
                details=[f"API query failed: {str(exc)}"],
            )
