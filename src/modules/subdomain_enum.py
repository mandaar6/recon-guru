"""
reconGuru Stage 1 — Subdomain Enumeration

Sources:
  - crt.sh
  - HackerTarget
  - AlienVault OTX
  - URLScan
  - SecurityTrails
  - VirusTotal
  - Wayback Machine
  - DNS Bruteforce (bundled wordlist via dnspython)
"""

from __future__ import annotations

import asyncio
import json
import random
import re
import socket
import time
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

import aiohttp
import dns.resolver
import dns.exception

from src import logger
from src.config_loader import get_user_agent, get_timeout, get_concurrency, is_stealth


class SubdomainEnum:
    """Stage 1: Collect subdomains from all enabled OSINT sources."""

    def __init__(self, config: dict[str, Any]):
        self.config = config
        self.sources_cfg = config.get("subdomain_sources", {})
        self.api_keys = config.get("api_keys", {})
        self.timeout = get_timeout(config)
        self.user_agent = get_user_agent(config)
        self.stealth = is_stealth(config)
        self.rate_ms = config.get("behaviour", {}).get("rate_limit_ms", 200)

    async def run(self, targets: list[str]) -> dict[str, Any]:
        """
        targets: typically a single-element list with the root domain.
        Returns { "subdomains": [...], "by_source": { subdomain: [sources] } }
        """
        domain = targets[0]
        all_by_source: dict[str, set[str]] = {}

        async with aiohttp.ClientSession(
            headers={"User-Agent": self.user_agent},
            connector=aiohttp.TCPConnector(ssl=False),
            timeout=aiohttp.ClientTimeout(total=self.timeout),
        ) as session:
            tasks = []

            source_fn_map = {
                "crtsh":           self._fetch_crtsh,
                "hackertarget":    self._fetch_hackertarget,
                "alienvault_otx":  self._fetch_alienvault,
                "urlscan":         self._fetch_urlscan,
                "securitytrails":  self._fetch_securitytrails,
                "virustotal":      self._fetch_virustotal,
                "wayback_machine": self._fetch_wayback,
            }

            for source_name, fn in source_fn_map.items():
                src_cfg = self.sources_cfg.get(source_name, {})
                if src_cfg.get("enabled", False):
                    tasks.append((source_name, fn(session, domain, src_cfg)))

            # Run all async source fetches concurrently
            if tasks:
                results = await asyncio.gather(
                    *(coro for _, coro in tasks), return_exceptions=True
                )
                for (source_name, _), result in zip(tasks, results):
                    if isinstance(result, Exception):
                        logger.warning(f"{source_name} fetch failed: {result}")
                        continue
                    for subdomain in result:
                        sub = self._normalize_subdomain(subdomain, domain)
                        if sub:
                            all_by_source.setdefault(sub, set()).add(source_name)
                    logger.success(f"[{source_name}] Found {len(result)} subdomains")

        # DNS Bruteforce (sync, run in thread pool)
        dns_cfg = self.sources_cfg.get("dns_bruteforce", {})
        if dns_cfg.get("enabled", False):
            logger.info("Starting DNS bruteforce...")
            brute_results = await self._dns_bruteforce(domain, dns_cfg)
            for subdomain in brute_results:
                sub = self._normalize_subdomain(subdomain, domain)
                if sub:
                    all_by_source.setdefault(sub, set()).add("dns_bruteforce")
            logger.success(f"[dns_bruteforce] Found {len(brute_results)} subdomains")

        # Build final structures
        by_source_serializable = {k: list(v) for k, v in all_by_source.items()}
        all_subdomains = sorted(all_by_source.keys())

        return {
            "subdomains": all_subdomains,
            "by_source": by_source_serializable,
        }

    # ------------------------------------------------------------------
    # OSINT source fetchers
    # ------------------------------------------------------------------

    async def _fetch_crtsh(
        self, session: aiohttp.ClientSession, domain: str, src_cfg: dict
    ) -> list[str]:
        url = src_cfg.get("url", "https://crt.sh/?q={domain}&output=json").format(
            domain=domain
        )
        await self._jitter()
        try:
            async with session.get(url) as resp:
                if resp.status != 200:
                    return []
                data = await resp.json(content_type=None)
                subs = set()
                for entry in data:
                    name_value = entry.get("name_value", "")
                    for name in name_value.splitlines():
                        name = name.strip().lstrip("*.")
                        subs.add(name)
                return list(subs)
        except Exception as e:
            logger.warning(f"crt.sh error: {e}")
            return []

    async def _fetch_hackertarget(
        self, session: aiohttp.ClientSession, domain: str, src_cfg: dict
    ) -> list[str]:
        url = src_cfg.get(
            "url", "https://api.hackertarget.com/hostsearch/?q={domain}"
        ).format(domain=domain)
        await self._jitter()
        try:
            async with session.get(url) as resp:
                if resp.status != 200:
                    return []
                text = await resp.text()
                subs = []
                for line in text.splitlines():
                    parts = line.split(",")
                    if parts:
                        subs.append(parts[0].strip())
                return subs
        except Exception as e:
            logger.warning(f"HackerTarget error: {e}")
            return []

    async def _fetch_alienvault(
        self, session: aiohttp.ClientSession, domain: str, src_cfg: dict
    ) -> list[str]:
        url = src_cfg.get(
            "url",
            "https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
        ).format(domain=domain)
        await self._jitter()
        try:
            async with session.get(url) as resp:
                if resp.status != 200:
                    return []
                data = await resp.json(content_type=None)
                subs = set()
                for entry in data.get("passive_dns", []):
                    hostname = entry.get("hostname", "")
                    if hostname:
                        subs.add(hostname)
                return list(subs)
        except Exception as e:
            logger.warning(f"AlienVault OTX error: {e}")
            return []

    async def _fetch_urlscan(
        self, session: aiohttp.ClientSession, domain: str, src_cfg: dict
    ) -> list[str]:
        api_key = self.api_keys.get("urlscan", "").strip()
        url = src_cfg.get(
            "url", "https://urlscan.io/api/v1/search/?q=domain:{domain}"
        ).format(domain=domain)
        headers = {}
        if api_key:
            headers["API-Key"] = api_key
        await self._jitter()
        try:
            async with session.get(url, headers=headers) as resp:
                if resp.status != 200:
                    return []
                data = await resp.json(content_type=None)
                subs = set()
                for result in data.get("results", []):
                    page = result.get("page", {})
                    domain_val = page.get("domain", "")
                    if domain_val:
                        subs.add(domain_val)
                return list(subs)
        except Exception as e:
            logger.warning(f"URLScan error: {e}")
            return []

    async def _fetch_securitytrails(
        self, session: aiohttp.ClientSession, domain: str, src_cfg: dict
    ) -> list[str]:
        api_key = self.api_keys.get("securitytrails", "").strip()
        if not api_key:
            return []
        url = src_cfg.get(
            "url",
            "https://api.securitytrails.com/v1/domain/{domain}/subdomains",
        ).format(domain=domain)
        headers = {"APIKEY": api_key}
        await self._jitter()
        try:
            async with session.get(url, headers=headers) as resp:
                if resp.status != 200:
                    return []
                data = await resp.json(content_type=None)
                subs = [
                    f"{s}.{domain}" for s in data.get("subdomains", [])
                ]
                return subs
        except Exception as e:
            logger.warning(f"SecurityTrails error: {e}")
            return []

    async def _fetch_virustotal(
        self, session: aiohttp.ClientSession, domain: str, src_cfg: dict
    ) -> list[str]:
        api_key = self.api_keys.get("virustotal", "").strip()
        if not api_key:
            return []
        url = src_cfg.get(
            "url",
            "https://www.virustotal.com/api/v3/domains/{domain}/subdomains",
        ).format(domain=domain)
        headers = {"x-apikey": api_key}
        await self._jitter()
        try:
            subs = []
            cursor = None
            while True:
                params = {}
                if cursor:
                    params["cursor"] = cursor
                async with session.get(url, headers=headers, params=params) as resp:
                    if resp.status != 200:
                        break
                    data = await resp.json(content_type=None)
                    for item in data.get("data", []):
                        subs.append(item.get("id", ""))
                    cursor = data.get("meta", {}).get("cursor")
                    if not cursor:
                        break
            return subs
        except Exception as e:
            logger.warning(f"VirusTotal error: {e}")
            return []

    async def _fetch_wayback(
        self, session: aiohttp.ClientSession, domain: str, src_cfg: dict
    ) -> list[str]:
        url = src_cfg.get(
            "url",
            "http://web.archive.org/cdx/search/cdx?url=*.{domain}&output=json&fl=original&collapse=urlkey",
        ).format(domain=domain)
        await self._jitter()
        try:
            async with session.get(url) as resp:
                if resp.status != 200:
                    return []
                data = await resp.json(content_type=None)
                subs = set()
                for row in data[1:]:  # first row is header
                    original_url = row[0] if row else ""
                    parsed = urlparse(original_url)
                    hostname = parsed.hostname or ""
                    if hostname:
                        subs.add(hostname)
                return list(subs)
        except Exception as e:
            logger.warning(f"Wayback Machine error: {e}")
            return []

    # ------------------------------------------------------------------
    # DNS Bruteforce
    # ------------------------------------------------------------------

    async def _dns_bruteforce(self, domain: str, dns_cfg: dict) -> list[str]:
        """Run DNS bruteforce using dnspython in a thread pool."""
        wordlist_path = Path(dns_cfg.get("wordlist", "wordlists/subdomains-top10k.txt"))
        threads = int(dns_cfg.get("threads", 50))
        timeout_s = float(dns_cfg.get("timeout", 3))

        # Find wordlist relative to project root
        if not wordlist_path.is_absolute():
            # Try relative to current working dir and script location
            candidates = [
                wordlist_path,
                Path(__file__).parent.parent.parent / wordlist_path,
            ]
            for c in candidates:
                if c.exists():
                    wordlist_path = c
                    break

        if not wordlist_path.exists():
            logger.warning(f"DNS bruteforce wordlist not found: {wordlist_path}")
            return []

        prefixes = [
            line.strip()
            for line in wordlist_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            if line.strip() and not line.startswith("#")
        ]

        logger.info(f"DNS bruteforce: {len(prefixes)} prefixes × {domain}")
        found: list[str] = []
        semaphore = asyncio.Semaphore(threads)

        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout_s
        resolver.timeout = timeout_s

        async def resolve_one(prefix: str):
            hostname = f"{prefix}.{domain}"
            async with semaphore:
                loop = asyncio.get_event_loop()
                try:
                    await loop.run_in_executor(
                        None, lambda: resolver.resolve(hostname, "A")
                    )
                    found.append(hostname)
                    if self.stealth:
                        await asyncio.sleep(random.uniform(0.1, 0.5))
                except (dns.exception.DNSException, Exception):
                    pass

        await asyncio.gather(*[resolve_one(p) for p in prefixes])
        return found

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _normalize_subdomain(self, name: str, domain: str) -> Optional[str]:
        """Clean and validate a subdomain string."""
        name = name.strip().lower().lstrip("*.")
        # Remove protocol prefix if any
        if "://" in name:
            parsed = urlparse(name)
            name = parsed.hostname or ""
        if not name:
            return None
        # Must end with the target domain
        if not (name == domain or name.endswith(f".{domain}")):
            return None
        # Basic domain validity
        if not re.match(r"^[a-z0-9][a-z0-9.\-]+[a-z0-9]$", name):
            return None
        return name

    async def _jitter(self):
        """Apply rate-limit jitter between requests."""
        if self.stealth:
            await asyncio.sleep(random.uniform(0.1, 0.5))
        else:
            await asyncio.sleep(self.rate_ms / 1000.0)
