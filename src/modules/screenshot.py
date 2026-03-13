"""
reconGuru Stage 7 — Screenshots

Uses gowitness CLI to screenshot all live (2xx) subdomains.
Saves PNGs to screenshots/<scheme>-<subdomain>.png
"""

from __future__ import annotations

import asyncio
import shutil
import subprocess
from pathlib import Path
from typing import Any

from src import logger


class Screenshot:
    """Stage 7: Web screenshots via gowitness."""

    def __init__(self, config: dict[str, Any]):
        self.config = config
        self.enrichment = config.get("enrichment", {})
        self.gowitness_cfg = self.enrichment.get("gowitness", {})

    async def run(self, targets: list[str], output_dir: Path) -> None:
        """
        targets: list of live (2xx) subdomains.
        output_dir: Path to screenshots/ directory.
        """
        binary = self.gowitness_cfg.get("binary", "gowitness")

        if not self.gowitness_cfg.get("enabled", True):
            logger.info("gowitness disabled in config — skipping screenshots")
            return

        if not shutil.which(binary):
            logger.warning(f"gowitness not found at '{binary}' — skipping screenshots")
            return

        output_dir.mkdir(parents=True, exist_ok=True)
        logger.info(f"Taking screenshots of {len(targets)} subdomains...")

        # Write URL list for gowitness
        urls = []
        for sub in targets:
            urls.append(f"https://{sub}")
            urls.append(f"http://{sub}")

        url_list_file = output_dir.parent / "_gowitness_urls.txt"
        url_list_file.write_text("\n".join(urls), encoding="utf-8")

        cmd = [
            binary,
            "file",
            "-f", str(url_list_file),
            "--screenshot-path", str(output_dir),
            "--no-http",  # don't start the built-in server
        ]

        logger.info(f"Running: {' '.join(cmd)}")
        loop = asyncio.get_event_loop()
        try:
            result = await loop.run_in_executor(
                None,
                lambda: subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=300,
                    cwd=str(output_dir.parent),
                ),
            )
            if result.returncode == 0:
                png_count = len(list(output_dir.glob("*.png")))
                logger.success(f"Screenshots complete: {png_count} images in {output_dir}")
            else:
                # Fallback: try gowitness scan --file syntax (older versions)
                await self._run_gowitness_fallback(binary, url_list_file, output_dir)
        except subprocess.TimeoutExpired:
            logger.warning("gowitness timed out")
        except Exception as e:
            logger.warning(f"gowitness error: {e}")
        finally:
            url_list_file.unlink(missing_ok=True)

    async def _run_gowitness_fallback(
        self, binary: str, url_file: Path, output_dir: Path
    ) -> None:
        """Try alternative gowitness CLI syntax for compatibility."""
        cmd = [
            binary,
            "scan",
            "file",
            "-f", str(url_file),
            "--screenshot-path", str(output_dir),
        ]
        loop = asyncio.get_event_loop()
        try:
            result = await loop.run_in_executor(
                None,
                lambda: subprocess.run(
                    cmd, capture_output=True, text=True, timeout=300
                ),
            )
            if result.returncode == 0:
                png_count = len(list(output_dir.glob("*.png")))
                logger.success(f"Screenshots (fallback): {png_count} images")
            else:
                logger.warning(f"gowitness fallback failed: {result.stderr[:200]}")
        except Exception as e:
            logger.warning(f"gowitness fallback error: {e}")
