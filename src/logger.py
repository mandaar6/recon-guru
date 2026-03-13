"""
reconGuru Logger — Colored console output with file logging support.
"""

import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

from colorama import Fore, Style, init

# Initialize colorama for cross-platform color support
init(autoreset=True)

_file_handler: Optional[logging.FileHandler] = None


def setup_logger(log_file: Optional[Path] = None) -> None:
    """Configure the root Python logger and optionally attach a file handler."""
    global _file_handler
    root = logging.getLogger("reconguru")
    root.setLevel(logging.DEBUG)
    root.propagate = False

    if not root.handlers:
        sh = logging.StreamHandler(sys.stdout)
        sh.setLevel(logging.DEBUG)
        root.addHandler(sh)

    if log_file and not _file_handler:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        _file_handler = logging.FileHandler(str(log_file), encoding="utf-8")
        _file_handler.setLevel(logging.DEBUG)
        fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
        _file_handler.setFormatter(fmt)
        root.addHandler(_file_handler)


def _ts() -> str:
    return datetime.now().strftime("%H:%M:%S")


def success(msg: str) -> None:
    """[+] Green — success / found something."""
    print(f"{Fore.GREEN}[+]{Style.RESET_ALL} {msg}")
    _log("INFO", msg)


def error(msg: str) -> None:
    """[-] Red — error / failure."""
    print(f"{Fore.RED}[-]{Style.RESET_ALL} {msg}", file=sys.stderr)
    _log("ERROR", msg)


def warning(msg: str) -> None:
    """[~] Yellow — warning."""
    print(f"{Fore.YELLOW}[~]{Style.RESET_ALL} {msg}")
    _log("WARNING", msg)


def info(msg: str) -> None:
    """[*] Blue — informational."""
    print(f"{Fore.CYAN}[*]{Style.RESET_ALL} {msg}")
    _log("INFO", msg)


def banner(text: str) -> None:
    """Print a section banner."""
    line = "=" * 60
    print(f"\n{Fore.MAGENTA}{line}")
    print(f"  {text}")
    print(f"{line}{Style.RESET_ALL}\n")


def _log(level: str, msg: str) -> None:
    logger = logging.getLogger("reconguru")
    if level == "INFO":
        logger.info(msg)
    elif level == "WARNING":
        logger.warning(msg)
    elif level == "ERROR":
        logger.error(msg)
    elif level == "DEBUG":
        logger.debug(msg)
