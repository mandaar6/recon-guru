"""
reconGuru Stage 6 — Shodan Enrichment (optional)

Queries Shodan for each live subdomain's resolved IP.
Only runs if api_keys.shodan is set in config.yaml.
"""

from __future__ import annotations

import asyncio
import socket
from typing import Any

from src import logger
from src.config_loader import get_api_key


class ShodanEnrich:
    """Stage 6: Shodan enrichment for additional intelligence."""

    def __init__(self, config: dict[str, Any]):
        self.config = config
        self.api_key = get_api_key(config, "shodan")

    async def run(self, targets: list[str]) -> dict[str, Any]:
        """
        targets: list of live (2xx) subdomains.
        Returns: { subdomain: { ip, open_ports, banners, tags, ... } }
        """
        if not self.api_key:
            logger.warning("Shodan API key not set — skipping enrichment")
            return {}

        try:
            import shodan as shodan_lib
        except ImportError:
            logger.error("shodan Python library not installed: pip install shodan")
            return {}

        api = shodan_lib.Shodan(self.api_key)
        results: dict[str, Any] = {}

        logger.info(f"Shodan enrichment for {len(targets)} subdomains...")

        loop = asyncio.get_event_loop()
        for sub in targets:
            ip = await self._resolve_ip(sub)
            if not ip:
                logger.warning(f"  Could not resolve {sub} — skipping Shodan")
                continue

            try:
                host_info = await loop.run_in_executor(
                    None, lambda i=ip: api.host(i)
                )
                banner_list = []
                for item in host_info.get("data", []):
                    port = item.get("port")
                    banner = item.get("data", "").strip()[:300]
                    banner_list.append({"port": port, "banner": banner})

                results[sub] = {
                    "ip": ip,
                    "open_ports": host_info.get("ports", []),
                    "banners": banner_list,
                    "tags": host_info.get("tags", []),
                    "country": host_info.get("country_name", ""),
                    "org": host_info.get("org", ""),
                    "isp": host_info.get("isp", ""),
                    "last_update": host_info.get("last_update", ""),
                    "vulns": list(host_info.get("vulns", {}).keys()),
                }
                logger.success(
                    f"  Shodan: {sub} ({ip}) — "
                    f"{len(host_info.get('ports', []))} port(s), "
                    f"{len(host_info.get('vulns', {}))} vuln(s)"
                )
            except Exception as e:
                logger.warning(f"  Shodan lookup failed for {sub} ({ip}): {e}")
                results[sub] = {"ip": ip, "error": str(e)}

        return results

    async def _resolve_ip(self, hostname: str) -> str:
        loop = asyncio.get_event_loop()
        try:
            return await loop.run_in_executor(
                None, lambda: socket.gethostbyname(hostname)
            )
        except Exception:
            return ""
