"""Static URL heuristic analysis.

Flags suspicious patterns without executing any client-side code:
- Raw IP addresses in host position
- High Shannon entropy in path segments
- Suspicious TLDs (.top, .xyz, .zip, .tk, .ml, etc.)
- Typosquatting detection against known popular domains
- Excessive URL length, subdomain depth, special character ratios
"""

from __future__ import annotations

import re
import math
from collections import Counter
from urllib.parse import urlparse
from typing import Optional

import Levenshtein

# ---------------------------------------------------------------------------
# Typosquatting — hardcoded fallback list of commonly phished brands
# ---------------------------------------------------------------------------

_HARDCODED_TOP_DOMAINS: list[str] = [
    "google.com", "youtube.com", "facebook.com", "twitter.com", "instagram.com",
    "linkedin.com", "apple.com", "microsoft.com", "amazon.com", "netflix.com",
    "paypal.com", "ebay.com", "wikipedia.org", "reddit.com", "yahoo.com",
    "bing.com", "office.com", "whatsapp.com", "tiktok.com", "spotify.com",
    "zoom.us", "dropbox.com", "adobe.com", "canva.com", "slack.com",
    "discord.com", "twitch.tv", "github.com", "gitlab.com", "stackoverflow.com",
    "salesforce.com", "oracle.com", "ibm.com", "intel.com", "cisco.com",
    "cloudflare.com", "godaddy.com", "namecheap.com", "bluehost.com",
    "shopify.com", "alibaba.com", "aliexpress.com", "walmart.com", "target.com",
    "bestbuy.com", "homedepot.com", "lowes.com", "costco.com", "kroger.com",
    "chase.com", "bankofamerica.com", "wellsfargo.com", "citibank.com",
    "capitalone.com", "americanexpress.com", "discover.com", "usbank.com",
    "truist.com", "pncbank.com", "tdbank.com", "schwab.com", "fidelity.com",
    "vanguard.com", "robinhood.com", "coinbase.com", "binance.com",
    "kraken.com", "airbnb.com", "booking.com", "expedia.com", "tripadvisor.com",
    "uber.com", "lyft.com", "doordash.com", "grubhub.com", "instacart.com",
    "etsy.com", "pinterest.com", "snapchat.com", "telegram.org",
    "signal.org", "protonmail.com", "outlook.com", "gmail.com", "icloud.com",
]

# ---------------------------------------------------------------------------
# Suspicious TLDs frequently used in phishing / malware campaigns
# ---------------------------------------------------------------------------

SUSPICIOUS_TLDS: set[str] = {
    ".top", ".xyz", ".zip", ".mov", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".cc", ".pw", ".su", ".bid", ".trade", ".download", ".loan", ".win",
    ".party", ".stream", ".racing", ".review", ".cricket", ".date", ".faith",
    ".space", ".work", ".click", ".link", ".online", ".site", ".website",
    ".tech", ".store", ".live", ".club", ".page", ".gdn", ".rest", ".bar",
    ".uno", ".kim", ".monster", ".men", ".host", ".press", ".pub",
}

# ---------------------------------------------------------------------------
# Phishing keywords — high-signal terms commonly found in phishing URLs
# ---------------------------------------------------------------------------

PHISHING_KEYWORDS: set[str] = {
    "login", "verify", "secure", "signin", "account", "password",
    "recover", "update", "confirm", "billing", "unlock", "auth",
    "validate", "reset", "access", "credential", "suspended", "limited",
    "webscr", "cgi-bin", "checkout",
}

# ---------------------------------------------------------------------------
# Homoglyph character mapping — lookalike substitutions used in phishing
# ---------------------------------------------------------------------------

HOMOGLYPH_MAP: dict[int, str] = {
    ord("0"): "o", ord("1"): "l", ord("3"): "e", ord("4"): "a",
    ord("5"): "s", ord("6"): "g", ord("8"): "b", ord("@"): "a",
    ord("$"): "s",
    # Cyrillic homoglyphs
    ord("\u0430"): "a",  # Cyrillic а
    ord("\u0435"): "e",  # Cyrillic е
    ord("\u043E"): "o",  # Cyrillic о
    ord("\u0441"): "c",  # Cyrillic с
    ord("\u0443"): "y",  # Cyrillic у
    ord("\u0445"): "x",  # Cyrillic х
    ord("\u0455"): "s",  # Cyrillic ѕ
    ord("\u0456"): "i",  # Cyrillic і
    ord("\u0458"): "j",  # Cyrillic ј
}

# ---------------------------------------------------------------------------
# Compiled patterns
# ---------------------------------------------------------------------------

IPV4_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
BASE64_RE = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")

# ---------------------------------------------------------------------------
# Global state — starts hardcoded, optionally refreshed from Cisco Umbrella
# ---------------------------------------------------------------------------

TOP_DOMAINS: list[str] = list(_HARDCODED_TOP_DOMAINS)


def _fetch_umbrella_top_domains(limit: int = 500) -> list[str]:
    """Fetch Cisco Umbrella top-1M and return the top `limit` domains.

    Falls back gracefully if the network is unavailable. Timeout is kept
    short (5s) to avoid blocking imports.
    """
    import httpx
    import io
    import zipfile

    url = "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"
    try:
        response = httpx.get(url, timeout=5.0, follow_redirects=True)
        response.raise_for_status()

        with zipfile.ZipFile(io.BytesIO(response.content)) as zf:
            filename = zf.namelist()[0]
            data = zf.read(filename).decode("utf-8", errors="ignore")

        domains: list[str] = []
        for line in data.splitlines()[:limit]:
            parts = line.strip().split(",")
            if len(parts) == 2:
                domains.append(parts[1].strip().lower())
        return domains if domains else []
    except Exception:
        return []


def _refresh_top_domains() -> None:
    """Attempt to refresh top domains from Cisco Umbrella (best-effort)."""
    global TOP_DOMAINS
    fetched = _fetch_umbrella_top_domains()
    if fetched:
        TOP_DOMAINS = fetched


# Kick off a background refresh (does not block import)
import threading
_thread = threading.Thread(target=_refresh_top_domains, daemon=True)
_thread.start()


# ---------------------------------------------------------------------------
# Static analysis helpers
# ---------------------------------------------------------------------------


def _is_raw_ip(hostname: str) -> bool:
    """Return True if the hostname is a raw IPv4 address."""
    if not hostname:
        return False
    hostname = hostname.strip("[]")
    return bool(IPV4_RE.match(hostname))


def _shannon_entropy(text: str) -> float:
    """Compute Shannon entropy of a string — higher = more random."""
    if not text:
        return 0.0
    total = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def _special_char_ratio(text: str) -> float:
    """Return the ratio of non-alphabetic characters in a string."""
    if not text:
        return 0.0
    special = sum(1 for c in text if not c.isalpha())
    return special / len(text)


def _levenshtein_norm(domain_a: str, domain_b: str) -> float:
    """Normalized Levenshtein distance (0.0 = identical, 1.0 = totally different)."""
    max_len = max(len(domain_a), len(domain_b))
    if max_len == 0:
        return 0.0
    return Levenshtein.distance(domain_a, domain_b) / max_len


# ---------------------------------------------------------------------------
# Result container
# ---------------------------------------------------------------------------

class _HeuristicResult:
    """Internal result from heuristic analysis."""

    __slots__ = ("score", "details", "domain", "is_raw_ip")

    def __init__(
        self, score: float, details: list[str], domain: str, is_raw_ip: bool
    ) -> None:
        self.score = score
        self.details = details
        self.domain = domain
        self.is_raw_ip = is_raw_ip


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------

class HeuristicAnalyzer:
    """Static URL analysis engine — zero network calls required.

    Each check adds to a cumulative risk score (0–100). The result is purely
    based on structural properties of the URL string.
    """

    MAX_SCORE = 100.0

    def __init__(self) -> None:
        self.top_domains: list[str] = TOP_DOMAINS
        self._known_tuples: list[tuple[str, str, str]] = []
        for d in self.top_domains:
            parts = d.rsplit(".", 1)
            body = parts[0]
            tld = "." + parts[-1] if len(parts) > 1 else ""
            self._known_tuples.append((d, body, tld))

    def analyze(self, url: str) -> _HeuristicResult:
        """Run all heuristic checks against a URL and return a scored result."""
        parsed = urlparse(url if "://" in url else f"http://{url}")
        hostname = parsed.hostname or ""
        domain = hostname.lower().removeprefix("www.")
        path = parsed.path or ""
        query = parsed.query or ""

        score = 0.0
        details: list[str] = []

        score, details = self._check_raw_ip(hostname, score, details)
        score, details = self._check_url_length(url, score, details)
        score, details = self._check_path_entropy(path, score, details)
        score, details = self._check_suspicious_tld(domain, score, details)
        domain_body = self._domain_body(domain)
        score, details = self._check_special_char_ratio(domain_body, score, details)
        score, details = self._check_subdomain_depth(hostname, domain, score, details)
        score, details, typosquatting_triggered = self._check_typosquatting(
            hostname, domain, score, details,
        )
        score, details = self._check_brand_in_path(
            hostname, path, query, score, details,
        )
        score, details = self._check_phishing_keywords(path, score, details)
        score, details = self._check_base64_in_path(path, score, details)
        score, details = self._check_homoglyph(
            domain_body, typosquatting_triggered, score, details,
        )

        score = min(score, self.MAX_SCORE)

        return _HeuristicResult(
            score=round(score, 1),
            details=details,
            domain=domain,
            is_raw_ip=_is_raw_ip(hostname),
        )

    # ------------------------------------------------------------------
    # Individual check methods
    # ------------------------------------------------------------------

    @staticmethod
    def _domain_body(domain: str) -> str:
        """Extract the body of a domain (strip TLD)."""
        return domain.rsplit(".", 1)[0] if "." in domain else domain

    @staticmethod
    def _check_raw_ip(
        hostname: str, score: float, details: list[str]
    ) -> tuple[float, list[str]]:
        if _is_raw_ip(hostname):
            score += 30.0
            details.append(f"Raw IP address used instead of domain: {hostname}")
        return score, details

    @staticmethod
    def _check_url_length(
        url: str, score: float, details: list[str]
    ) -> tuple[float, list[str]]:
        url_len = len(url)
        if url_len > 150:
            score += 15.0
            details.append(f"Excessively long URL ({url_len} chars)")
        elif url_len > 75:
            score += 10.0
            details.append(f"Long URL ({url_len} chars)")
        return score, details

    @staticmethod
    def _check_path_entropy(
        path: str, score: float, details: list[str]
    ) -> tuple[float, list[str]]:
        if not path or len(path) <= 10:
            return score, details
        entropy = _shannon_entropy(path)
        if entropy > 4.0:
            score += 20.0
            details.append(
                f"Very high path entropy ({entropy:.2f}) — likely encoded/random"
            )
        elif entropy > 3.0:
            score += 12.0
            details.append(f"High path entropy ({entropy:.2f}) — suspicious")
        return score, details

    @staticmethod
    def _check_suspicious_tld(
        domain: str, score: float, details: list[str]
    ) -> tuple[float, list[str]]:
        tld_match = re.search(r"(\.[a-z]+)$", domain)
        if tld_match:
            tld = tld_match.group(1)
            if tld in SUSPICIOUS_TLDS:
                score += 20.0
                details.append(f"Suspicious TLD: {tld}")
        return score, details

    @staticmethod
    def _check_special_char_ratio(
        domain_body: str, score: float, details: list[str]
    ) -> tuple[float, list[str]]:
        ratio = _special_char_ratio(domain_body)
        if ratio > 0.5:
            score += 12.0
            details.append(f"High special-character ratio in domain ({ratio:.0%})")
        return score, details

    @staticmethod
    def _check_subdomain_depth(
        hostname: str, domain: str, score: float, details: list[str]
    ) -> tuple[float, list[str]]:
        subdomain_count = hostname.count(".") - (1 if "." in domain else 0)
        if subdomain_count > 4:
            score += 10.0
            details.append(f"Excessive subdomain depth ({subdomain_count} levels)")
        return score, details

    def _check_typosquatting(
        self, hostname: str, domain: str, score: float, details: list[str]
    ) -> tuple[float, list[str], bool]:
        triggered = False
        if not domain:
            return score, details, triggered

        suspicious_matches: list[str] = []
        input_tld = "." + domain.rsplit(".", 1)[-1] if "." in domain else ""
        input_body = self._domain_body(domain)
        input_body_clean = re.sub(r"^[\w-]+\.", "", input_body)

        tokens: set[str] = set()
        for part in hostname.split("."):
            tokens.add(part)
            tokens.update(part.split("-"))

        for known_full, known_body, known_tld in self._known_tuples:
            if len(known_body) < 4:
                continue

            if input_body_clean == known_body and input_tld != known_tld:
                suspicious_matches.append(known_full)
                if len(suspicious_matches) >= 3:
                    break
                continue

            for token in tokens:
                if len(token) < 4:
                    continue
                norm_dist = _levenshtein_norm(token, known_body)
                if 0.0 < norm_dist <= 0.25:
                    suspicious_matches.append(known_full)
                    break
                if norm_dist == 0.0 and not hostname.endswith(known_full):
                    suspicious_matches.append(known_full)
                    break
            if len(suspicious_matches) >= 3:
                break

            wlen = len(known_body)
            if len(input_body) >= wlen:
                for start in range(len(input_body) - wlen + 1):
                    window = input_body[start:start + wlen]
                    norm_dist = _levenshtein_norm(window, known_body)
                    if 0.0 < norm_dist <= 0.25:
                        if known_full not in suspicious_matches:
                            suspicious_matches.append(known_full)
                        break

        if suspicious_matches:
            triggered = True
            score += 30.0
            details.append(
                "Potential typosquatting — similar to: "
                + ", ".join(suspicious_matches[:3])
            )
        return score, details, triggered

    def _check_brand_in_path(
        self, hostname: str, path: str, query: str,
        score: float, details: list[str],
    ) -> tuple[float, list[str]]:
        full_url_text = (path + "?" + query).lower() if query else path.lower()
        brands_in_path: list[str] = []
        if not full_url_text:
            return score, details
        for _, known_body, known_tld in self._known_tuples:
            if len(known_body) < 4:
                continue
            if known_body in full_url_text:
                if not hostname.endswith(known_body + known_tld):
                    brands_in_path.append(known_body)
            if len(brands_in_path) >= 3:
                break
        if brands_in_path:
            score += 25.0
            details.append(
                "Brand name in URL path on non-matching domain: "
                + ", ".join(brands_in_path[:3])
            )
        return score, details

    @staticmethod
    def _check_phishing_keywords(
        path: str, score: float, details: list[str]
    ) -> tuple[float, list[str]]:
        path_lower = path.lower()
        found_keywords = [kw for kw in PHISHING_KEYWORDS if kw in path_lower]
        if found_keywords:
            score += 15.0
            details.append(
                "Suspicious keywords in path: " + ", ".join(found_keywords[:5])
            )
        return score, details

    @staticmethod
    def _check_base64_in_path(
        path: str, score: float, details: list[str]
    ) -> tuple[float, list[str]]:
        if not path or len(path) <= 20:
            return score, details
        path_segments = [s for s in path.split("/") if len(s) > 20]
        b64_hits = sum(1 for seg in path_segments if BASE64_RE.match(seg))
        if b64_hits > 0:
            score += 15.0
            details.append(
                f"Base64-encoded content detected in URL path ({b64_hits} segment(s))"
            )
        return score, details

    def _check_homoglyph(
        self, domain_body: str, typosquatting_triggered: bool,
        score: float, details: list[str],
    ) -> tuple[float, list[str]]:
        if typosquatting_triggered or len(domain_body) < 4:
            return score, details
        normalized_body = domain_body.translate(HOMOGLYPH_MAP)
        if normalized_body == domain_body:
            return score, details
        for known_full, known_body, _ in self._known_tuples:
            if len(known_body) < 4:
                continue
            dist = _levenshtein_norm(normalized_body, known_body)
            if 0.0 < dist <= 0.15:
                score += 25.0
                details.append(
                    f"Homoglyph attack detected — "
                    f"'{domain_body}' looks like '{known_body}' "
                    f"from {known_full}"
                )
                break
        return score, details
