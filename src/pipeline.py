"""
reconGuru Pipeline Orchestrator — Decides which modules run, in what order,
wires up authorization prompt, and persists results to the output directory.
"""

from __future__ import annotations

import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src import logger
from src.config_loader import get_output_dir, is_stealth, get_concurrency


class Pipeline:
    """Central orchestrator for all reconGuru pipeline stages."""

    VERSION = "1.0.0"

    def __init__(self, cfg: dict[str, Any], stealth: bool = False, no_confirm: bool = False):
        self.cfg = cfg
        self.stealth = stealth or is_stealth(cfg)
        self.no_confirm = no_confirm

    # ------------------------------------------------------------------
    # Authorization prompt
    # ------------------------------------------------------------------

    def _confirm_authorization(self, domain: str) -> None:
        """Print an authorization prompt and exit if not confirmed."""
        if self.no_confirm:
            return
        if not self.cfg.get("behaviour", {}).get("confirm_before_scan", True):
            return
        answer = input(
            f"\nYou are about to scan {domain}. Confirm you have authorization "
            f"to test this target? [y/N]: "
        ).strip()
        if answer.lower() != "y":
            logger.info("Scan aborted — authorization not confirmed.")
            sys.exit(0)

    # ------------------------------------------------------------------
    # Output directory management
    # ------------------------------------------------------------------

    def _make_output_dir(self, domain: str) -> Path:
        """Create and return a timestamped output directory for the domain."""
        ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        base = get_output_dir(self.cfg)
        out_dir = Path(base) / domain / ts
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "analysis").mkdir(exist_ok=True)
        (out_dir / "screenshots").mkdir(exist_ok=True)
        return out_dir

    def _save_json(self, path: Path, data: Any) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, default=str)
        logger.success(f"Saved: {path}")

    # ------------------------------------------------------------------
    # Full pipeline
    # ------------------------------------------------------------------

    async def run_full(self, domain: str | list[str]) -> None:
        """Run all 8 stages in sequence."""
        if isinstance(domain, list):
            domain = domain[0]

        self._confirm_authorization(domain)

        out_dir = self._make_output_dir(domain)
        logger.setup_logger(out_dir / "run.log")

        logger.banner(f"Starting full recon pipeline for: {domain}")
        logger.info(f"Output directory: {out_dir}")

        # Stage 1 — Subdomain Enumeration
        subdomains, subdomains_by_source = await self._stage_subdomain_enum(domain, out_dir)

        # Stage 2 — Live Probing
        live_data = await self._stage_live_probe(domain, subdomains, out_dir)
        live_subdomains = live_data.get("results", {}).get("2xx", [])

        # Stage 3 — Tech Stack
        tech_data = await self._stage_tech_stack(live_subdomains, out_dir)

        # Stage 4 + 5 — Port Scan + Exploit Lookup
        ports_data, exploits_data = await self._stage_port_scan(live_subdomains, out_dir)

        # Stage 6 — Shodan Enrichment
        shodan_data = await self._stage_shodan(live_subdomains, out_dir)

        # Stage 7 — Screenshots
        await self._stage_screenshots(live_subdomains, out_dir)

        # Stage 8 — HTML Report
        await self._stage_report(
            domain=domain,
            out_dir=out_dir,
            subdomains=subdomains,
            live_data=live_data,
            tech_data=tech_data,
            ports_data=ports_data,
            exploits_data=exploits_data,
            shodan_data=shodan_data,
        )

        logger.banner(f"Recon complete for {domain}. Results in: {out_dir}")

    # ------------------------------------------------------------------
    # Stage runners (individual subcommands)
    # ------------------------------------------------------------------

    async def run_stage(self, stage: str, targets: str | list[str]) -> None:
        """Run a single named stage."""
        if isinstance(targets, str):
            domain = targets
            target_list = [targets]
        else:
            domain = targets[0] if targets else "unknown"
            target_list = targets

        self._confirm_authorization(domain)

        # Try to use newest existing output dir for this domain, or create new
        out_dir = self._resolve_or_create_output_dir(domain)
        logger.setup_logger(out_dir / "run.log")

        if stage == "subdomains":
            await self._stage_subdomain_enum(domain, out_dir)

        elif stage == "probe":
            # Load existing subdomains if available
            subs_file = out_dir / "subdomains.txt"
            if subs_file.exists():
                subs = [l.strip() for l in subs_file.read_text().splitlines() if l.strip()]
            else:
                subs = target_list
            await self._stage_live_probe(domain, subs, out_dir)

        elif stage == "tech":
            live_file = out_dir / "live_subdomains.json"
            if live_file.exists():
                with open(live_file) as f:
                    live_data = json.load(f)
                targets_2xx = live_data.get("results", {}).get("2xx", [])
            else:
                targets_2xx = target_list
            await self._stage_tech_stack(targets_2xx, out_dir)

        elif stage == "portscan":
            live_file = out_dir / "live_subdomains.json"
            if live_file.exists():
                with open(live_file) as f:
                    live_data = json.load(f)
                targets_2xx = live_data.get("results", {}).get("2xx", [])
            else:
                targets_2xx = target_list
            await self._stage_port_scan(targets_2xx, out_dir)

        elif stage == "enrich":
            live_file = out_dir / "live_subdomains.json"
            if live_file.exists():
                with open(live_file) as f:
                    live_data = json.load(f)
                targets_2xx = live_data.get("results", {}).get("2xx", [])
            else:
                targets_2xx = target_list
            await self._stage_shodan(targets_2xx, out_dir)

        elif stage == "report":
            await self._stage_report_from_existing(domain, out_dir)

        else:
            logger.error(f"Unknown stage: {stage}")
            sys.exit(1)

    # ------------------------------------------------------------------
    # Internal stage methods
    # ------------------------------------------------------------------

    async def _stage_subdomain_enum(
        self, domain: str, out_dir: Path
    ) -> tuple[list[str], dict]:
        logger.banner("Stage 1 — Subdomain Enumeration")
        from src.modules.subdomain_enum import SubdomainEnum
        mod = SubdomainEnum(self.cfg)
        result = await mod.run([domain])

        subdomains: list[str] = result.get("subdomains", [])
        by_source: dict = result.get("by_source", {})

        # Save raw list
        subs_file = out_dir / "subdomains.txt"
        subs_file.write_text("\n".join(subdomains), encoding="utf-8")
        logger.success(f"Found {len(subdomains)} unique subdomains → {subs_file}")

        # Save by-source JSON
        self._save_json(out_dir / "subdomains_by_source.json", by_source)

        return subdomains, by_source

    async def _stage_live_probe(
        self, domain: str, subdomains: list[str], out_dir: Path
    ) -> dict:
        logger.banner("Stage 2 — Live Subdomain Detection")
        from src.modules.live_probe import LiveProbe
        mod = LiveProbe(self.cfg)
        result = await mod.run(subdomains)

        # Inject metadata
        result["meta"] = {
            "domain": domain,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "total_found": len(subdomains),
            "live_count": len(result.get("results", {}).get("2xx", [])),
        }

        self._save_json(out_dir / "live_subdomains.json", result)
        live_count = result["meta"]["live_count"]
        logger.success(f"{live_count} live (2xx) subdomains discovered")
        return result

    async def _stage_tech_stack(
        self, live_subdomains: list[str], out_dir: Path
    ) -> dict:
        logger.banner("Stage 3 — Tech Stack Fingerprinting")
        if not live_subdomains:
            logger.warning("No live subdomains — skipping tech stack stage")
            return {}
        from src.modules.tech_stack import TechStack
        mod = TechStack(self.cfg)
        result = await mod.run(live_subdomains)
        self._save_json(out_dir / "analysis" / "tech_stack.json", result)
        return result

    async def _stage_port_scan(
        self, live_subdomains: list[str], out_dir: Path
    ) -> tuple[dict, dict]:
        logger.banner("Stage 4+5 — Port Scanning + CVE/Exploit Lookup")
        if not live_subdomains:
            logger.warning("No live subdomains — skipping port scan stage")
            return {}, {}
        from src.modules.port_scan import PortScan
        from src.modules.exploit_lookup import ExploitLookup

        ps_mod = PortScan(self.cfg)
        ports_data = await ps_mod.run(live_subdomains)

        # Stage 5 — enrich each service with CVEs/exploits
        el_mod = ExploitLookup(self.cfg)
        exploits_data = await el_mod.run(ports_data)

        # Merge exploit data back into ports_data
        for host, host_data in ports_data.items():
            for port_entry in host_data.get("open_ports", []):
                service_ver = f"{port_entry.get('service', '')} {port_entry.get('version', '')}".strip()
                if service_ver in exploits_data:
                    ed = exploits_data[service_ver]
                    port_entry["cves"] = [c["id"] for c in ed.get("cves", [])]
                    port_entry["exploits"] = [
                        f"EDB-ID: {e['edb_id']} — {e['title']}"
                        for e in ed.get("exploits", [])
                    ]

        self._save_json(out_dir / "analysis" / "ports_services.json", ports_data)
        self._save_json(out_dir / "analysis" / "exploits_cves.json", exploits_data)
        return ports_data, exploits_data

    async def _stage_shodan(
        self, live_subdomains: list[str], out_dir: Path
    ) -> dict:
        logger.banner("Stage 6 — Shodan Enrichment")
        if not self.cfg.get("enrichment", {}).get("shodan", {}).get("enabled", False):
            logger.warning("Shodan enrichment disabled — skipping")
            return {}
        from src.modules.shodan_enrich import ShodanEnrich
        mod = ShodanEnrich(self.cfg)
        result = await mod.run(live_subdomains)
        self._save_json(out_dir / "analysis" / "shodan.json", result)
        return result

    async def _stage_screenshots(
        self, live_subdomains: list[str], out_dir: Path
    ) -> None:
        logger.banner("Stage 7 — Screenshots")
        if not live_subdomains:
            logger.warning("No live subdomains — skipping screenshots")
            return
        if not self.cfg.get("output", {}).get("screenshot_subdomains", True):
            logger.info("Screenshots disabled in config — skipping")
            return
        from src.modules.screenshot import Screenshot
        mod = Screenshot(self.cfg)
        await mod.run(live_subdomains, out_dir / "screenshots")

    async def _stage_report(self, domain: str, out_dir: Path, **kwargs) -> None:
        logger.banner("Stage 8 — HTML Report Generation")
        from src.modules.report_gen import ReportGen
        mod = ReportGen(self.cfg)
        await mod.run(
            targets=[domain],
            out_dir=out_dir,
            version=self.VERSION,
            **kwargs,
        )

    async def _stage_report_from_existing(self, domain: str, out_dir: Path) -> None:
        """Load existing JSON files and regenerate the HTML report."""
        logger.banner("Stage 8 — Regenerating HTML Report from Existing Data")

        def _load(path: Path) -> dict:
            if path.exists():
                with open(path) as f:
                    return json.load(f)
            return {}

        live_data = _load(out_dir / "live_subdomains.json")
        by_source = _load(out_dir / "subdomains_by_source.json")
        subdomains = list(by_source.keys())
        tech_data = _load(out_dir / "analysis" / "tech_stack.json")
        ports_data = _load(out_dir / "analysis" / "ports_services.json")
        exploits_data = _load(out_dir / "analysis" / "exploits_cves.json")
        shodan_data = _load(out_dir / "analysis" / "shodan.json")

        from src.modules.report_gen import ReportGen
        mod = ReportGen(self.cfg)
        await mod.run(
            targets=[domain],
            out_dir=out_dir,
            version=self.VERSION,
            subdomains=subdomains,
            live_data=live_data,
            tech_data=tech_data,
            ports_data=ports_data,
            exploits_data=exploits_data,
            shodan_data=shodan_data,
        )

    def _resolve_or_create_output_dir(self, domain: str) -> Path:
        """Return the most recent output dir for domain, or create a new one."""
        base = get_output_dir(self.cfg) / domain
        base = Path(base)
        if base.exists():
            subdirs = sorted(base.iterdir(), reverse=True)
            if subdirs:
                existing = subdirs[0]
                (existing / "analysis").mkdir(exist_ok=True)
                (existing / "screenshots").mkdir(exist_ok=True)
                return existing
        return self._make_output_dir(domain)
