"""Async network inspection engine.

Performs non-invasive network reconnaissance:
- HTTP redirect chain tracing (no JS execution, strict 3s timeouts)
- SSL/TLS certificate inspection (expiry, self-signed, issuer)
- WHOIS domain creation date lookup
- DNS resolution check

No executable code (JS/HTML) is ever rendered or evaluated.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

import httpx
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.backends import default_backend

try:
    import whois

    WHOIS_AVAILABLE = True
except Exception:  # pragma: no cover
    WHOIS_AVAILABLE = False


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

TIMEOUT = 3.0  # seconds — strict deadline for all network calls
MAX_REDIRECTS = 5
USER_AGENT = "MaliciousURLScanner/1.0 (no-JS; security analysis tool)"
SSL_PORT = 443

# IP ranges blocked to prevent SSRF
_BLOCKED_NETWORKS = [
    ipaddress.IPv4Network("127.0.0.0/8"),      # loopback
    ipaddress.IPv4Network("10.0.0.0/8"),       # private A
    ipaddress.IPv4Network("172.16.0.0/12"),    # private B
    ipaddress.IPv4Network("192.168.0.0/16"),   # private C
    ipaddress.IPv4Network("169.254.0.0/16"),   # link-local
    ipaddress.IPv4Network("0.0.0.0/8"),        # current network
    ipaddress.IPv6Network("::1/128"),           # loopback v6
    ipaddress.IPv6Network("fe80::/10"),         # link-local v6
    ipaddress.IPv6Network("fc00::/7"),          # unique local v6
]


def _is_private_host(hostname: str) -> bool:
    """Return True if resolving *hostname* yields a private/routable-only IP."""
    # Check if it's already a literal IP
    try:
        addr = ipaddress.ip_address(hostname.strip("[]"))
        for net in _BLOCKED_NETWORKS:
            if addr in net:
                return True
        return False
    except ValueError:
        pass

    # Resolve hostname and check all addresses
    try:
        addrinfo = socket.getaddrinfo(hostname, None)
        for _, _, _, _, sockaddr in addrinfo:
            ip = sockaddr[0]
            addr = ipaddress.ip_address(ip)
            for net in _BLOCKED_NETWORKS:
                if addr in net:
                    return True
    except Exception:
        pass

    return False


# ---------------------------------------------------------------------------
# Result container
# ---------------------------------------------------------------------------

class _NetworkResult:
    """Internal result from network inspection."""

    __slots__ = (
        "score", "details", "redirect_chain", "ssl_info", "whois_days_old",
    )

    def __init__(
        self,
        score: float,
        details: list[str],
        redirect_chain: list[str],
        ssl_info: Optional[dict],
        whois_days_old: Optional[int],
    ) -> None:
        self.score = score
        self.details = details
        self.redirect_chain = redirect_chain
        self.ssl_info = ssl_info
        self.whois_days_old = whois_days_old


# ---------------------------------------------------------------------------
# Inspector
# ---------------------------------------------------------------------------

class NetworkInspector:
    """Async network inspection — DNS, redirects, SSL, WHOIS."""

    MAX_SCORE = 100.0

    def __init__(self, client: Optional[httpx.AsyncClient] = None) -> None:
        self._client = client

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is not None:
            return self._client
        return httpx.AsyncClient(
            timeout=httpx.Timeout(TIMEOUT),
            follow_redirects=True,
            max_redirects=MAX_REDIRECTS,
            headers={"User-Agent": USER_AGENT},
        )

    async def inspect(self, url: str) -> _NetworkResult:
        """Run all network checks concurrently for a given URL."""
        parsed = urlparse(url if "://" in url else f"http://{url}")
        hostname = parsed.hostname or ""
        domain = hostname.lower().removeprefix("www.")

        # SSRF protection — refuse to connect to private/internal IPs
        if hostname and _is_private_host(hostname):
            return _NetworkResult(
                score=0.0,
                details=["Skipped — host resolves to a private/internal IP address"],
                redirect_chain=[url],
                ssl_info=None,
                whois_days_old=None,
            )

        http_task = self._trace_redirects(url)
        ssl_task = self._inspect_ssl(hostname)
        whois_task = self._check_whois(domain)
        dns_task = self._resolve_dns(hostname)

        http_res, ssl_info, whois_days, dns_resolved = await asyncio.gather(
            http_task, ssl_task, whois_task, dns_task,
        )
        redirect_chain, host_reachable = http_res

        score = 0.0
        details: list[str] = []

        # --- Host reachability ---
        if not host_reachable:
            score += 20.0
            details.append("Host unreachable — connection refused or timed out")
        chain_len = len(redirect_chain)
        if chain_len > 4:
            score += 25.0
            details.append(f"Excessive redirect chain ({chain_len} hops)")
        elif chain_len > 2:
            score += 12.0
            details.append(f"Long redirect chain ({chain_len} hops)")

        hop_domains: set[str] = set()
        for hop in redirect_chain:
            h = urlparse(hop).hostname
            if h:
                hop_domains.add(h)
        if len(hop_domains) > 3:
            score += 12.0
            details.append(
                f"Redirects through {len(hop_domains)} different domains"
            )

        # --- SSL certificate analysis ---
        if ssl_info:
            if ssl_info.get("is_self_signed"):
                score += 30.0
                details.append("Self-signed SSL certificate")
            if ssl_info.get("is_expired"):
                score += 25.0
                details.append("Expired SSL certificate")
            days_left = ssl_info.get("days_until_expiry", 365)
            if days_left < 30:
                score += 10.0
                details.append(
                    f"SSL certificate expires soon ({days_left} days)"
                )

        # --- WHOIS domain age ---
        if whois_days is not None:
            if whois_days < 7:
                score += 25.0
                details.append(
                    f"Domain registered very recently ({whois_days} days ago)"
                )
            elif whois_days < 30:
                score += 12.0
                details.append(
                    f"Domain registered recently ({whois_days} days ago)"
                )

        # --- DNS resolution ---
        if not dns_resolved:
            score += 25.0
            details.append("DNS resolution failed — domain may not exist")

        score = min(score, self.MAX_SCORE)

        return _NetworkResult(
            score=round(score, 1),
            details=details,
            redirect_chain=redirect_chain,
            ssl_info=ssl_info,
            whois_days_old=whois_days,
        )

    # ------------------------------------------------------------------
    # Redirect tracing
    # ------------------------------------------------------------------

    async def _trace_redirects(self, url: str) -> tuple[list[str], bool]:
        """Trace the HTTP redirect chain without executing any JS/HTML.

        Returns (chain, reachable) where reachable indicates the server
        actually responded (even with an error status).
        """
        chain: list[str] = [url]
        reachable = False
        try:
            client = await self._get_client()
            resp = await client.get(url)
            reachable = True
            for r in resp.history:
                chain.append(str(r.url))
            if str(resp.url) != chain[-1]:
                chain.append(str(resp.url))
        except Exception:
            pass
        return chain, reachable

    # ------------------------------------------------------------------
    # SSL certificate inspection
    # ------------------------------------------------------------------

    async def _inspect_ssl(self, hostname: str) -> Optional[dict]:
        """Inspect the TLS certificate presented by *hostname* on port 443."""
        if not hostname:
            return None

        try:
            context = ssl.create_default_context()
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED

            loop = asyncio.get_running_loop()
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(hostname, SSL_PORT, ssl=context),
                timeout=TIMEOUT,
            )

            sock = writer.get_extra_info("socket")
            cert_bin = sock.getpeercert(binary_form=True)  # type: ignore[union-attr]
            writer.close()
            await writer.wait_closed()

            cert = x509.load_der_x509_certificate(cert_bin, default_backend())

            now = datetime.now(timezone.utc)
            expires = cert.not_valid_after_utc
            start = cert.not_valid_before_utc
            is_expired = now > expires
            days_until = max(0, (expires - now).days)
            is_self_signed = cert.issuer == cert.subject

            issuer = "Unknown"
            try:
                cn_list = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
                if cn_list:
                    issuer = cn_list[0].value  # type: ignore[assignment]
            except Exception:
                pass

            return {
                "issuer": str(issuer),
                "valid_from": start.isoformat(),
                "valid_until": expires.isoformat(),
                "is_expired": is_expired,
                "days_until_expiry": days_until,
                "is_self_signed": is_self_signed,
            }
        except Exception:
            return None

    # ------------------------------------------------------------------
    # WHOIS domain age
    # ------------------------------------------------------------------

    async def _check_whois(self, domain: str) -> Optional[int]:
        """Return the number of days since the domain was registered, or None."""
        if not WHOIS_AVAILABLE or not domain:
            return None

        try:
            w = await asyncio.to_thread(whois.whois, domain)

            creation_date: Optional[datetime] = None
            if isinstance(w.creation_date, list):
                creation_date = w.creation_date[0]
            elif isinstance(w.creation_date, datetime):
                creation_date = w.creation_date

            if creation_date:
                if creation_date.tzinfo is None:
                    creation_date = creation_date.replace(tzinfo=timezone.utc)
                else:
                    creation_date = creation_date.astimezone(timezone.utc)
                delta = datetime.now(timezone.utc) - creation_date
                return max(0, delta.days)
            return None
        except Exception:
            return None

    # ------------------------------------------------------------------
    # DNS resolution
    # ------------------------------------------------------------------

    async def _resolve_dns(self, hostname: str) -> bool:
        """Return True if the hostname resolves via DNS."""
        if not hostname:
            return False
        try:
            await asyncio.to_thread(socket.getaddrinfo, hostname, 80)
            return True
        except Exception:
            return False
