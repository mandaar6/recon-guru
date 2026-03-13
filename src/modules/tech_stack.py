"""
reconGuru Stage 3 — Tech Stack Fingerprinting

- Runs whatweb CLI against live subdomains
- Runs wappalyzer CLI against live subdomains
- Captures security response headers
- Flags missing security headers as medium-severity findings
"""

from __future__ import annotations

import asyncio
import json
import re
import shutil
import subprocess
from typing import Any

import aiohttp

from src import logger
from src.config_loader import get_user_agent, get_timeout, is_stealth

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
]

CAPTURED_HEADERS = [
    "Server",
    "X-Powered-By",
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
]


class TechStack:
    """Stage 3: Tech stack fingerprinting via whatweb, wappalyzer, and headers."""

    def __init__(self, config: dict[str, Any]):
        self.config = config
        self.enrichment = config.get("enrichment", {})
        self.user_agent = get_user_agent(config)
        self.timeout = get_timeout(config)
        self.stealth = is_stealth(config)

    async def run(self, targets: list[str]) -> dict[str, Any]:
        """
        targets: list of live (2xx) subdomains.
        Returns: { subdomain: { technologies, headers, missing_headers, findings } }
        """
        results: dict[str, Any] = {}
        logger.info(f"Tech stack fingerprinting {len(targets)} subdomains...")

        connector = aiohttp.TCPConnector(ssl=False)
        async with aiohttp.ClientSession(
            headers={"User-Agent": self.user_agent},
            connector=connector,
            timeout=aiohttp.ClientTimeout(total=self.timeout),
        ) as session:
            tasks = [self._analyze_subdomain(session, sub) for sub in targets]
            gathered = await asyncio.gather(*tasks, return_exceptions=True)

        for sub, result in zip(targets, gathered):
            if isinstance(result, Exception):
                logger.warning(f"Tech stack error for {sub}: {result}")
                results[sub] = self._empty_result()
            else:
                results[sub] = result

        return results

    async def _analyze_subdomain(
        self, session: aiohttp.ClientSession, subdomain: str
    ) -> dict[str, Any]:
        """Collect technology fingerprints and header analysis for one subdomain."""
        technologies: list[str] = []
        headers_captured: dict[str, str | None] = {}

        # --- Fetch headers via aiohttp ---
        for scheme in ("https", "http"):
            url = f"{scheme}://{subdomain}"
            try:
                async with session.get(
                    url,
                    allow_redirects=True,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                ) as resp:
                    raw_headers = dict(resp.headers)
                    for h in CAPTURED_HEADERS:
                        # Case-insensitive lookup
                        val = next(
                            (v for k, v in raw_headers.items() if k.lower() == h.lower()),
                            None,
                        )
                        headers_captured[h] = val
                    # Extract basic tech hints from headers
                    server = headers_captured.get("Server") or ""
                    powered_by = headers_captured.get("X-Powered-By") or ""
                    if server:
                        technologies.append(server.split("/")[0].strip())
                    if powered_by:
                        technologies.append(powered_by.split("/")[0].strip())
                break  # success, don't try http fallback
            except Exception:
                continue

        # --- Run whatweb CLI ---
        if self.enrichment.get("whatweb", {}).get("enabled", True):
            whatweb_bin = self.enrichment.get("whatweb", {}).get("binary", "whatweb")
            ww_techs = await self._run_whatweb(whatweb_bin, subdomain)
            technologies.extend(ww_techs)

        # --- Run wappalyzer CLI ---
        if self.enrichment.get("wappalyzer", {}).get("enabled", True):
            wappalyzer_bin = self.enrichment.get("wappalyzer", {}).get("binary", "wappalyzer")
            wap_techs = await self._run_wappalyzer(wappalyzer_bin, subdomain)
            technologies.extend(wap_techs)

        # Deduplicate, filter blanks
        technologies = list(dict.fromkeys(t for t in technologies if t))

        # --- Header analysis ---
        missing_headers = [
            h for h in SECURITY_HEADERS if not headers_captured.get(h)
        ]

        findings = [
            {
                "type": "missing_header",
                "header": h,
                "severity": "medium",
            }
            for h in missing_headers
        ]

        if missing_headers:
            logger.warning(
                f"  {subdomain}: missing headers: {', '.join(missing_headers)}"
            )

        return {
            "technologies": technologies,
            "headers": headers_captured,
            "missing_headers": missing_headers,
            "findings": findings,
        }

    async def _run_whatweb(self, binary: str, subdomain: str) -> list[str]:
        """Run whatweb CLI and parse technologies."""
        if not shutil.which(binary):
            logger.warning(f"whatweb not found at '{binary}' — skipping")
            return []
        try:
            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(
                None,
                lambda: subprocess.run(
                    [binary, "--log-json=-", f"https://{subdomain}"],
                    capture_output=True,
                    text=True,
                    timeout=30,
                ),
            )
            techs = []
            for line in result.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    if isinstance(data, list):
                        for entry in data:
                            for tech_name in entry.get("plugins", {}).keys():
                                techs.append(tech_name)
                    elif isinstance(data, dict):
                        for tech_name in data.get("plugins", {}).keys():
                            techs.append(tech_name)
                except json.JSONDecodeError:
                    # Try regex fallback for non-JSON whatweb output
                    matches = re.findall(r'\[([A-Za-z0-9\.\-\+]+)[^\]]*\]', line)
                    techs.extend(matches)
            return list(dict.fromkeys(techs))
        except subprocess.TimeoutExpired:
            logger.warning(f"whatweb timed out for {subdomain}")
            return []
        except Exception as e:
            logger.warning(f"whatweb error for {subdomain}: {e}")
            return []

    async def _run_wappalyzer(self, binary: str, subdomain: str) -> list[str]:
        """Run wappalyzer CLI and parse technologies."""
        if not shutil.which(binary):
            logger.warning(f"wappalyzer not found at '{binary}' — skipping")
            return []
        try:
            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(
                None,
                lambda: subprocess.run(
                    [binary, f"https://{subdomain}"],
                    capture_output=True,
                    text=True,
                    timeout=30,
                ),
            )
            techs = []
            try:
                data = json.loads(result.stdout)
                techs = [t.get("name", "") for t in data.get("technologies", [])]
            except json.JSONDecodeError:
                # Some wappalyzer CLIs output plain text
                for line in result.stdout.splitlines():
                    line = line.strip()
                    if line and not line.startswith("{"):
                        techs.append(line)
            return [t for t in techs if t]
        except subprocess.TimeoutExpired:
            logger.warning(f"wappalyzer timed out for {subdomain}")
            return []
        except Exception as e:
            logger.warning(f"wappalyzer error for {subdomain}: {e}")
            return []

    @staticmethod
    def _empty_result() -> dict[str, Any]:
        return {
            "technologies": [],
            "headers": {h: None for h in CAPTURED_HEADERS},
            "missing_headers": SECURITY_HEADERS[:],
            "findings": [
                {"type": "missing_header", "header": h, "severity": "medium"}
                for h in SECURITY_HEADERS
            ],
        }
