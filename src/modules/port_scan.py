"""
reconGuru Stage 4 — Port Scanning

1. Resolve IPs for all live subdomains
2. Run masscan over all IPs for ports 0-65535
3. Pipe open ports into nmap for service/version detection
4. Merge results into ports_services.json schema
"""

from __future__ import annotations

import asyncio
import json
import re
import shutil
import socket
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from src import logger
from src.config_loader import is_stealth


class PortScan:
    """Stage 4: masscan + nmap port scanning."""

    def __init__(self, config: dict[str, Any]):
        self.config = config
        self.port_cfg = config.get("port_scanning", {})
        self.masscan_cfg = self.port_cfg.get("masscan", {})
        self.nmap_cfg = self.port_cfg.get("nmap", {})
        self.stealth = is_stealth(config)

    async def run(self, targets: list[str]) -> dict[str, Any]:
        """
        targets: list of live (2xx) subdomains.
        Returns: { subdomain: { ip, open_ports: [{port, protocol, service, version}] } }
        """
        logger.info(f"Port scanning {len(targets)} subdomains...")

        # Resolve IPs
        ip_map: dict[str, str] = {}
        for sub in targets:
            ip = await self._resolve_ip(sub)
            if ip:
                ip_map[sub] = ip
            else:
                logger.warning(f"Could not resolve IP for {sub} — skipping port scan")

        if not ip_map:
            logger.warning("No IPs resolved — skipping port scan")
            return {}

        # Run masscan
        masscan_results: dict[str, list[dict]] = {}
        if self.masscan_cfg.get("enabled", True) and shutil.which("masscan"):
            masscan_results = await self._run_masscan(list(ip_map.values()))
        else:
            if not shutil.which("masscan"):
                logger.warning("masscan not found — skipping masscan stage")
            else:
                logger.warning("masscan disabled in config")

        # Build IP → subdomain reverse map
        ip_to_sub: dict[str, str] = {v: k for k, v in ip_map.items()}

        # Run nmap per host
        results: dict[str, Any] = {}
        if self.nmap_cfg.get("enabled", True) and shutil.which("nmap"):
            for sub, ip in ip_map.items():
                open_ports_from_masscan = masscan_results.get(ip, [])
                port_list = [str(p["port"]) for p in open_ports_from_masscan]

                if not port_list:
                    # Fallback: scan common ports if masscan found nothing
                    port_list = ["80", "443", "22", "21", "25", "8080", "8443"]

                nmap_data = await self._run_nmap(ip, port_list)
                results[sub] = {
                    "ip": ip,
                    "open_ports": nmap_data,
                }
                if nmap_data:
                    logger.success(
                        f"  {sub} ({ip}): {len(nmap_data)} open port(s)"
                    )
        else:
            if not shutil.which("nmap"):
                logger.warning("nmap not found — using masscan results only")
            for sub, ip in ip_map.items():
                masscan_ports = masscan_results.get(ip, [])
                results[sub] = {
                    "ip": ip,
                    "open_ports": [
                        {
                            "port": p["port"],
                            "protocol": p.get("protocol", "tcp"),
                            "service": "",
                            "version": "",
                            "cves": [],
                            "exploits": [],
                        }
                        for p in masscan_ports
                    ],
                }

        return results

    # ------------------------------------------------------------------

    async def _resolve_ip(self, hostname: str) -> str:
        """Resolve hostname to IP, returning empty string on failure."""
        loop = asyncio.get_event_loop()
        try:
            info = await loop.run_in_executor(
                None,
                lambda: socket.gethostbyname(hostname),
            )
            return info
        except Exception:
            return ""

    async def _run_masscan(self, ips: list[str]) -> dict[str, list[dict]]:
        """
        Run masscan against a list of IPs for the configured port range.
        Returns: { ip: [ { port, protocol } ] }
        """
        ports = self.masscan_cfg.get("ports", "0-65535")
        rate = str(self.masscan_cfg.get("rate", 1000))

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", delete=False, prefix="masscan_targets_"
        ) as f:
            f.write("\n".join(set(ips)))
            targets_file = f.name

        with tempfile.NamedTemporaryFile(
            suffix=".json", delete=False, prefix="masscan_out_"
        ) as f:
            out_file = f.name

        cmd = [
            "masscan",
            "-iL", targets_file,
            "-p", ports,
            "--rate", rate,
            "-oJ", out_file,
            "--wait", "3",
        ]
        if self.stealth:
            cmd += ["--rate", "100"]

        logger.info(f"Running masscan: ports={ports}, rate={rate}")
        try:
            loop = asyncio.get_event_loop()
            proc_result = await loop.run_in_executor(
                None,
                lambda: subprocess.run(
                    cmd, capture_output=True, text=True, timeout=600
                ),
            )
            if proc_result.returncode not in (0, 1):
                logger.warning(f"masscan exited with code {proc_result.returncode}")

            results: dict[str, list[dict]] = {}
            out_path = Path(out_file)
            if out_path.exists():
                raw = out_path.read_text(encoding="utf-8").strip()
                # masscan JSON output is newline-separated objects wrapped in []
                raw = raw.strip("[] \n")
                for chunk in re.split(r",\s*\{", raw):
                    chunk = chunk.strip()
                    if not chunk.startswith("{"):
                        chunk = "{" + chunk
                    try:
                        entry = json.loads(chunk)
                        ip = entry.get("ip", "")
                        for port_data in entry.get("ports", []):
                            results.setdefault(ip, []).append(
                                {
                                    "port": int(port_data.get("port", 0)),
                                    "protocol": port_data.get("proto", "tcp"),
                                }
                            )
                    except json.JSONDecodeError:
                        continue
            return results
        except subprocess.TimeoutExpired:
            logger.warning("masscan timed out")
            return {}
        except Exception as e:
            logger.warning(f"masscan error: {e}")
            return {}
        finally:
            Path(targets_file).unlink(missing_ok=True)
            Path(out_file).unlink(missing_ok=True)

    async def _run_nmap(self, ip: str, ports: list[str]) -> list[dict]:
        """
        Run nmap against a specific IP & port list.
        Returns list of { port, protocol, service, version, cves, exploits }
        """
        port_str = ",".join(ports)
        flags_str = self.nmap_cfg.get("flags", "-sV -sC --open")
        flags = flags_str.split()

        with tempfile.NamedTemporaryFile(
            suffix=".xml", delete=False, prefix="nmap_out_"
        ) as f:
            out_file = f.name

        cmd = ["nmap"] + flags + ["-p", port_str, "-oX", out_file, ip]
        logger.info(f"  nmap {ip}: ports {port_str[:60]}...")

        try:
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(
                None,
                lambda: subprocess.run(
                    cmd, capture_output=True, text=True, timeout=300
                ),
            )
            return self._parse_nmap_xml(out_file)
        except subprocess.TimeoutExpired:
            logger.warning(f"nmap timed out for {ip}")
            return []
        except Exception as e:
            logger.warning(f"nmap error for {ip}: {e}")
            return []
        finally:
            Path(out_file).unlink(missing_ok=True)

    @staticmethod
    def _parse_nmap_xml(xml_file: str) -> list[dict]:
        """Parse nmap XML output into list of port entries."""
        entries = []
        try:
            tree = ET.parse(xml_file)
            root = tree.getroot()
            for host in root.findall("host"):
                ports_elem = host.find("ports")
                if ports_elem is None:
                    continue
                for port_elem in ports_elem.findall("port"):
                    state = port_elem.find("state")
                    if state is None or state.get("state") != "open":
                        continue
                    portid = int(port_elem.get("portid", 0))
                    protocol = port_elem.get("protocol", "tcp")
                    svc = port_elem.find("service")
                    service_name = ""
                    service_version = ""
                    if svc is not None:
                        service_name = svc.get("name", "")
                        product = svc.get("product", "")
                        version = svc.get("version", "")
                        if product:
                            service_name = product
                        service_version = version

                    entries.append(
                        {
                            "port": portid,
                            "protocol": protocol,
                            "service": service_name,
                            "version": service_version,
                            "cves": [],
                            "exploits": [],
                        }
                    )
        except ET.ParseError as e:
            logger.warning(f"Failed to parse nmap XML: {e}")
        except FileNotFoundError:
            pass
        return entries
