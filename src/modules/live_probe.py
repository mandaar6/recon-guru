"""
reconGuru Stage 2 — Live Subdomain Detection

Probes all discovered subdomains with async HTTP + HTTPS requests.
Groups results into: 2xx, 3xx, 4xx, 5xx, timeout.
Only 2xx subdomains proceed to later stages.
"""

from __future__ import annotations

import asyncio
import random
import socket
from typing import Any

import aiohttp

from src import logger
from src.config_loader import get_user_agent, get_timeout, get_concurrency, is_stealth


class LiveProbe:
    """Stage 2: HTTP/HTTPS liveness probe for all discovered subdomains."""

    def __init__(self, config: dict[str, Any]):
        self.config = config
        self.timeout = get_timeout(config)
        self.user_agent = get_user_agent(config)
        self.stealth = is_stealth(config)
        self.concurrency = get_concurrency(config, stealth_override=self.stealth)
        self.rate_ms = config.get("behaviour", {}).get("rate_limit_ms", 200)

    async def run(self, targets: list[str]) -> dict[str, Any]:
        """
        targets: list of subdomains (bare hostnames).
        Returns { "results": { "2xx": [...], "3xx": [...], ... } }
        """
        logger.info(f"Probing {len(targets)} subdomains (concurrency={self.concurrency})")

        semaphore = asyncio.Semaphore(self.concurrency)
        results: dict[str, list[str]] = {
            "2xx": [],
            "3xx": [],
            "4xx": [],
            "5xx": [],
            "timeout": [],
        }

        connector = aiohttp.TCPConnector(ssl=False, limit=self.concurrency)
        timeout_obj = aiohttp.ClientTimeout(total=self.timeout)

        async with aiohttp.ClientSession(
            connector=connector,
            timeout=timeout_obj,
            headers={"User-Agent": self.user_agent},
        ) as session:
            tasks = [self._probe_subdomain(session, semaphore, sub) for sub in targets]
            probe_results = await asyncio.gather(*tasks, return_exceptions=True)

        for sub, result in zip(targets, probe_results):
            if isinstance(result, Exception):
                results["timeout"].append(sub)
                continue
            bucket = result  # string bucket key
            results[bucket].append(sub)

        total_live = len(results["2xx"])
        logger.success(
            f"Live probe complete: {total_live} live (2xx) / "
            f"{len(results['3xx'])} redirect / "
            f"{len(results['4xx'])} client error / "
            f"{len(results['5xx'])} server error / "
            f"{len(results['timeout'])} timeout"
        )

        return {"results": results}

    async def _probe_subdomain(
        self,
        session: aiohttp.ClientSession,
        semaphore: asyncio.Semaphore,
        subdomain: str,
    ) -> str:
        """
        Try HTTPS first, then HTTP. Return bucket string: 2xx/3xx/4xx/5xx/timeout.
        """
        async with semaphore:
            if self.stealth:
                await asyncio.sleep(random.uniform(0.1, 0.5))
            else:
                await asyncio.sleep(self.rate_ms / 1000.0)

            for scheme in ("https", "http"):
                url = f"{scheme}://{subdomain}"
                try:
                    async with session.get(
                        url,
                        allow_redirects=False,
                        timeout=aiohttp.ClientTimeout(total=self.timeout),
                    ) as resp:
                        status = resp.status
                        bucket = self._bucket(status)
                        if bucket == "2xx":
                            logger.success(f"  [{status}] {url}")
                        elif bucket == "3xx":
                            logger.info(f"  [{status}] {url}")
                        else:
                            logger.warning(f"  [{status}] {url}")
                        return bucket
                except asyncio.TimeoutError:
                    continue
                except aiohttp.ClientConnectorError:
                    continue
                except Exception:
                    continue

            # Both schemes failed
            logger.warning(f"  [timeout] {subdomain}")
            return "timeout"

    @staticmethod
    def _bucket(status: int) -> str:
        if 200 <= status < 300:
            return "2xx"
        elif 300 <= status < 400:
            return "3xx"
        elif 400 <= status < 500:
            return "4xx"
        elif 500 <= status < 600:
            return "5xx"
        return "timeout"
