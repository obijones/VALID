"""Guarded fetcher for primary sources (Phase 2b, following stage).

Follows a link to a primary source (a vendor advisory, a government notice, a
researcher post) under strict policy, because the URL comes from untrusted
article text:

- HTTPS only, no userinfo, port 443 only.
- The host must be on the allowlist in config/primary_sources.yaml.
- Every resolved IP must be globally routable (no private, loopback, link-local,
  reserved or multicast address, including an IPv4-mapped IPv6 one).
- robots.txt is honored, fetched through this same guard, not urllib.
- Redirects are followed manually with follow_redirects=False forced on every
  request (the shared client follows them, which this must not), re-validating
  each hop.
- Only text/html is accepted, read as a bounded stream with a wall-clock
  deadline, so a huge or slow body cannot exhaust memory or stall a run.
- Only TLP:CLEAR material is kept; any other Traffic Light Protocol marking is
  rejected and the marking recorded.

This module only fetches and vets. Storing primary sources and wiring the stage
into the pipeline is the following PR. fetch_primary never raises: every outcome
is a FetchResult, with `ok` false and a `reason` code on rejection, so a bad
link can neither abort a run nor hide why it was skipped.

Residual risks (acceptable behind the allowlist, recorded for the reviewer):
httpx re-resolves the host at connect, so there is a DNS-rebinding window between
the IP check and the connection; and if HTTPS_PROXY is set the proxy resolves
DNS, so the IP check does not bind at all.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urljoin, urlsplit
from urllib.robotparser import RobotFileParser

import httpx
import yaml

from ..config import ConfigError
from ..extract import tlp_marking

log = logging.getLogger(__name__)

Resolver = Callable[[str], list[str]]


@dataclass
class PrimaryConfig:
    enabled: bool
    allowlist: frozenset[str]
    max_fetch_per_run: int
    timeout_seconds: float
    polite_delay_seconds: float
    user_agent: str
    max_bytes: int
    max_redirects: int
    reliability: str | None = None   # Admiralty source-reliability letter for primary sources


@dataclass
class FetchResult:
    ok: bool
    reason: str | None = None   # rejection reason code when ok is False
    url: str | None = None      # the final URL, after any redirects
    html: str | None = None     # the response body (text/html)
    tlp: str | None = None       # the Traffic Light Protocol marking seen, or None


def load_primary_config(config_dir: str | Path = "config") -> PrimaryConfig:
    path = Path(config_dir) / "primary_sources.yaml"
    if not path.exists():
        raise ConfigError(f"Missing config file: {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path} must contain a YAML mapping at the top level")
    allowlist = frozenset(_valid_allow_entry(h, path) for h in (data.get("allowlist") or []))

    def _num(key: str, default: float) -> float:
        try:
            return type(default)(data.get(key, default))
        except (TypeError, ValueError):
            raise ConfigError(f"{path}: '{key}' must be a number")

    return PrimaryConfig(
        enabled=bool(data.get("enabled", False)),
        allowlist=allowlist,
        max_fetch_per_run=int(_num("max_fetch_per_run", 20)),
        timeout_seconds=_num("timeout_seconds", 20.0),
        polite_delay_seconds=_num("polite_delay_seconds", 2.0),
        user_agent=str(data.get("user_agent", "valid/0.1")),
        max_bytes=int(_num("max_bytes", 3_000_000)),
        max_redirects=int(_num("max_redirects", 3)),
        reliability=_valid_reliability(data.get("reliability"), path),
    )


def _valid_reliability(value: object, path: Path) -> str | None:
    """An Admiralty source-reliability letter A to F, or None when unrated."""
    if value is None:
        return None
    letter = str(value).strip().upper()
    if letter not in {"A", "B", "C", "D", "E", "F"}:
        raise ConfigError(f"{path}: 'reliability' must be a letter A to F, or null")
    return letter


def _valid_allow_entry(entry: object, path: Path) -> str:
    if not isinstance(entry, str) or not entry.strip():
        raise ConfigError(f"{path}: allowlist entries must be non-empty hostnames")
    host = _norm_host(entry)
    if any(c in host for c in "/:*") or "." not in host:
        raise ConfigError(
            f"{path}: allowlist entry '{entry}' must be a bare hostname "
            "(no scheme, port, path or wildcard, and at least one dot)"
        )
    return host


def _norm_host(hostname: str | None) -> str:
    return (hostname or "").strip().rstrip(".").lower()


def host_allowed(hostname: str, allowlist: frozenset[str]) -> bool:
    """A host is allowed if it equals an allowlisted domain or is a subdomain of
    one. Subdomain match is on a label boundary, so "evil-cisa.gov" does not
    match "cisa.gov"."""
    h = _norm_host(hostname)
    return any(h == d or h.endswith("." + d) for d in allowlist)


def vet_url(url: str, allowlist: frozenset[str]) -> str | None:
    """Return the normalized hostname if the URL is fetchable under policy
    (https, no userinfo, port 443 only, host on the allowlist), else None. The
    decision is made on the freshly parsed hostname, never a stored value."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme.lower() != "https":
        return None
    if parts.username or parts.password:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if port not in (None, 443):
        return None
    host = _norm_host(parts.hostname)
    if not host or not host_allowed(host, allowlist):
        return None
    return host


def _default_resolver(hostname: str) -> list[str]:
    return [info[4][0] for info in socket.getaddrinfo(hostname, 443, proto=socket.IPPROTO_TCP)]


def ips_safe(hostname: str, resolver: Resolver) -> bool:
    """True only if every address the host resolves to is globally routable.
    Rejects private, loopback, link-local, reserved, multicast and unspecified
    addresses, and unwraps an IPv4-mapped IPv6 address before checking it. Any
    resolver failure (including a UnicodeError from a malformed IDNA label) is
    treated as unsafe."""
    try:
        addrs = resolver(hostname)
    except Exception:
        return False
    if not addrs:
        return False
    for addr in addrs:
        try:
            ip: ipaddress._BaseAddress = ipaddress.ip_address(addr)
        except ValueError:
            return False
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if not ip.is_global or ip.is_multicast:
            return False
    return True


def _vet_request_url(
    url: str, cfg: PrimaryConfig, resolver: Resolver
) -> tuple[httpx.URL | None, str | None]:
    """Vet a URL and return the httpx.URL to actually request, re-checking that
    httpx parses it to the same host, scheme and port as urlsplit did (the
    classic SSRF parser-differential guard). Returns (url, None) or (None,
    reason)."""
    host = vet_url(url, cfg.allowlist)
    if host is None:
        return None, "off_allowlist"
    if not ips_safe(host, resolver):
        return None, "bad_ip"
    try:
        hu = httpx.URL(url)
    except httpx.InvalidURL:
        return None, "bad_url"
    if hu.scheme != "https" or hu.userinfo or _norm_host(hu.host) != host or hu.port not in (None, 443):
        return None, "parser_mismatch"
    return hu, None


def _stream(
    client: httpx.Client, hu: httpx.URL, cfg: PrimaryConfig, *, accept: Callable | None
) -> tuple[int | None, httpx.Headers | None, str | None, str | None]:
    """One guarded streaming GET, redirects never followed. Returns (status,
    headers, text, reason). The body is read only for a 200 that `accept`
    approves, bounded by max_bytes and a wall-clock deadline. Never raises."""
    try:
        with client.stream("GET", hu, follow_redirects=False) as resp:
            status, headers = resp.status_code, resp.headers
            if 300 <= status < 400 or status != 200:
                return status, headers, None, None
            if accept is not None and not accept(headers):
                return status, headers, None, "non_html"
            start, total, chunks = time.monotonic(), 0, []
            for chunk in resp.iter_bytes():
                if time.monotonic() - start > cfg.timeout_seconds:
                    return status, headers, None, "too_slow"
                total += len(chunk)
                if total > cfg.max_bytes:
                    return status, headers, None, "too_large"
                chunks.append(chunk)
            text = b"".join(chunks).decode(resp.encoding or "utf-8", "replace")
            return status, headers, text, None
    except Exception as exc:  # noqa: BLE001 - a bad link must never abort the run
        log.info("Primary stream error for %s: %s", hu, exc)
        return None, None, None, "http_error"


def _guarded_stream(
    client: httpx.Client, url: str, cfg: PrimaryConfig, resolver: Resolver, *, accept: Callable | None
) -> tuple[int | None, httpx.Headers | None, str | None, str | None]:
    hu, reason = _vet_request_url(url, cfg, resolver)
    if reason is not None:
        return None, None, None, reason
    assert hu is not None
    return _stream(client, hu, cfg, accept=accept)


def _robots_allows(
    client: httpx.Client, url: str, host: str, cfg: PrimaryConfig,
    resolver: Resolver, cache: dict[str, RobotFileParser | None],
) -> bool:
    """Honor robots.txt, fetched through the guard. 404 allows, 401/403 disallow,
    anything else (5xx, a redirect, a transport error) skips the host this run.
    Cached per host."""
    if host not in cache:
        status, _, text, reason = _guarded_stream(
            client, f"https://{host}/robots.txt", cfg, resolver, accept=None
        )
        if reason is not None or status is None:
            cache[host] = None
        elif status == 404:
            rp = RobotFileParser()
            rp.parse([])  # nothing disallowed
            cache[host] = rp
        elif status == 200 and text is not None:
            rp = RobotFileParser()
            rp.parse(text.splitlines())
            cache[host] = rp
        else:  # 401, 403, any 3xx, any 5xx
            cache[host] = None
    rp = cache[host]
    return rp is not None and rp.can_fetch(cfg.user_agent, url)


def _is_html(headers: httpx.Headers) -> bool:
    return "text/html" in headers.get("content-type", "").lower()


def fetch_primary(
    url: str,
    cfg: PrimaryConfig,
    *,
    client: httpx.Client | None = None,
    resolver: Resolver | None = None,
    robots_cache: dict[str, RobotFileParser | None] | None = None,
) -> FetchResult:
    """Fetch a primary source under full policy. Returns a FetchResult: `ok` with
    the final url, html and TLP marking, or not `ok` with a `reason` code. Pass a
    `robots_cache` dict to share robots decisions across a run. Never raises."""
    resolver = resolver or _default_resolver
    robots_cache = robots_cache if robots_cache is not None else {}
    owns_client = client is None
    if client is None:
        client = httpx.Client(
            headers={"User-Agent": cfg.user_agent},
            timeout=cfg.timeout_seconds,
            follow_redirects=False,
        )
    try:
        current = url
        for _ in range(cfg.max_redirects + 1):
            host = vet_url(current, cfg.allowlist)
            if host is None:
                return FetchResult(ok=False, reason="off_allowlist")
            if not ips_safe(host, resolver):
                return FetchResult(ok=False, reason="bad_ip")
            if not _robots_allows(client, current, host, cfg, resolver, robots_cache):
                return FetchResult(ok=False, reason="robots")
            status, headers, text, reason = _guarded_stream(
                client, current, cfg, resolver, accept=_is_html
            )
            if reason is not None:
                return FetchResult(ok=False, reason=reason)
            if status is not None and 300 <= status < 400:
                location = headers.get("location") if headers else None
                if not location:
                    return FetchResult(ok=False, reason="no_location")
                current = urljoin(current, location)
                continue
            if status != 200:
                return FetchResult(ok=False, reason="bad_status")
            tlp = tlp_marking(text)
            if tlp is not None and tlp != "CLEAR":
                log.info("Skipping %s: marked TLP:%s, not CLEAR", current, tlp)
                return FetchResult(ok=False, reason="tlp", tlp=tlp)
            return FetchResult(ok=True, url=current, html=text, tlp=tlp)
        return FetchResult(ok=False, reason="too_many_redirects")
    except Exception as exc:  # noqa: BLE001 - belt and braces; a link must never abort a run
        log.info("Primary fetch aborted for %s: %s", url, exc)
        return FetchResult(ok=False, reason="error")
    finally:
        if owns_client:
            client.close()
