"""
reconGuru CLI — Argument parser and entry point.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from src import __version__
from src import logger
from src.config_loader import load_config


ASCII_BANNER = r"""
██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗ ██████╗ ██╗   ██╗██████╗ ██╗   ██╗
██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║██╔════╝ ██║   ██║██╔══██╗██║   ██║
██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║██║  ███╗██║   ██║██████╔╝██║   ██║
██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║██║   ██║██║   ██║██╔══██╗██║   ██║
██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║╚██████╔╝╚██████╔╝██║  ██║╚██████╔╝
╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝
                        Modular Recon Framework v{ver}
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reconGuru",
        description="Modular automated recon framework for bug bounty hunters and pentesters.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"reconGuru {__version__}")

    # Global flags
    parser.add_argument(
        "--config", "-c",
        default="./config/config.yaml",
        metavar="CONFIG",
        help="Path to config.yaml (default: ./config/config.yaml)",
    )
    parser.add_argument(
        "--output-dir", "-o",
        default=None,
        metavar="OUTPUT_DIR",
        help="Override output base directory (default from config)",
    )
    parser.add_argument(
        "--input-file", "-i",
        default=None,
        metavar="INPUT_FILE",
        help="Path to a .txt file with one domain/subdomain per line",
    )
    parser.add_argument(
        "--stealth",
        action="store_true",
        default=False,
        help="Stealth mode: random 100-500ms jitter, concurrency capped to 10",
    )
    parser.add_argument(
        "--no-confirm",
        action="store_true",
        default=False,
        help="Skip the authorization confirmation prompt",
    )
    parser.add_argument(
        "--format",
        choices=["json", "html", "both"],
        default="both",
        help="Output format (default: both)",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND", required=True)

    # full
    p_full = subparsers.add_parser("full", help="Run entire pipeline (stages 1-8)")
    p_full.add_argument("domain", help="Target domain")

    # subdomains
    p_sub = subparsers.add_parser("subdomains", help="Stage 1: Subdomain enumeration only")
    p_sub.add_argument("domain", help="Target domain")

    # probe
    p_probe = subparsers.add_parser("probe", help="Stage 2: Live subdomain detection")
    p_probe.add_argument("domain", help="Target domain or path to subdomains file")

    # tech
    p_tech = subparsers.add_parser("tech", help="Stage 3: Tech stack fingerprinting")
    p_tech.add_argument("domain", help="Target domain or path to subdomains file")

    # portscan
    p_port = subparsers.add_parser("portscan", help="Stages 4+5: Port scan + CVE lookup")
    p_port.add_argument("domain", help="Target domain or path to subdomains file")

    # enrich
    p_enrich = subparsers.add_parser("enrich", help="Stage 6: Shodan enrichment")
    p_enrich.add_argument("domain", help="Target domain or path to subdomains file")

    # report
    p_report = subparsers.add_parser("report", help="Stage 8: Regenerate HTML report")
    p_report.add_argument("domain", help="Target domain (uses existing output)")

    return parser


def resolve_targets(args: argparse.Namespace) -> list[str]:
    """
    Return list of target domains/subdomains.
    Uses --input-file if provided, otherwise the positional domain argument.
    """
    if args.input_file:
        path = Path(args.input_file)
        if not path.exists():
            logger.error(f"Input file not found: {path}")
            sys.exit(1)
        targets = [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        ]
        logger.info(f"Loaded {len(targets)} targets from {path}")
        return targets
    return [args.domain]


def main() -> None:
    print(ASCII_BANNER.format(ver=__version__))

    parser = build_parser()
    args = parser.parse_args()

    # Load config
    cfg = load_config(args.config)

    # Apply CLI overrides
    if args.output_dir:
        cfg["output"]["base_dir"] = args.output_dir
    if args.stealth:
        cfg["behaviour"]["stealth_mode"] = True
    if args.format != "both":
        cfg["output"]["formats"] = [args.format]

    # Resolve targets
    targets = resolve_targets(args)

    # Import pipeline and dispatch
    from src.pipeline import Pipeline

    pipeline = Pipeline(cfg=cfg, stealth=args.stealth, no_confirm=args.no_confirm)

    command_map = {
        "full": lambda: pipeline.run_full(targets[0] if len(targets) == 1 else targets),
        "subdomains": lambda: pipeline.run_stage(
            "subdomains", targets[0] if len(targets) == 1 else targets
        ),
        "probe": lambda: pipeline.run_stage("probe", targets),
        "tech": lambda: pipeline.run_stage("tech", targets),
        "portscan": lambda: pipeline.run_stage("portscan", targets),
        "enrich": lambda: pipeline.run_stage("enrich", targets),
        "report": lambda: pipeline.run_stage("report", targets[0]),
    }

    cmd_fn = command_map.get(args.command)
    if cmd_fn:
        import asyncio
        asyncio.run(cmd_fn())
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
