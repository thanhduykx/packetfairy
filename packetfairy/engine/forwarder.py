# Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
"""IP forwarding control on Windows via netsh.

Forwarded traffic is what WinDivert's NETWORK_FORWARD layer sees, so
forwarding must be ON for the whole MITM to work.
"""
from __future__ import annotations

import logging
import re
import subprocess

logger = logging.getLogger(__name__)


def _run(args: list[str]) -> str:
    result = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", check=True)
    return result.stdout


def list_connected_interfaces() -> list[tuple[int, str]]:
    """Return [(if_index, name)] for interfaces currently in the Up state."""
    out = _run(["netsh", "interface", "ipv4", "show", "interfaces"])
    interfaces = []
    for line in out.splitlines():
        match = re.match(
            r"\s*(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(.+?)\s*$",
            line,
        )
        if match and match.group(4).lower() in ("connected", "up"):
            interfaces.append((int(match.group(1)), match.group(5).strip()))
    return interfaces


def enable_forwarding() -> list[str]:
    """Enable forwarding on every connected interface. Returns affected names."""
    changed = []
    for idx, name in list_connected_interfaces():
        try:
            _run(["netsh", "interface", "ipv4", "set", "interface", str(idx), "forwarding=enabled"])
            changed.append(f"{idx}:{name}")
        except subprocess.CalledProcessError as exc:
            logger.warning("Could not enable forwarding on %s: %s", name, exc.stderr or exc)
    if changed:
        logger.info("IP forwarding enabled on: %s", ", ".join(changed))
    return changed


def disable_forwarding(indices: list[int]) -> None:
    for idx in indices:
        try:
            _run(["netsh", "interface", "ipv4", "set", "interface", str(idx), "forwarding=disabled"])
        except subprocess.CalledProcessError as exc:
            logger.warning("Could not disable forwarding on idx %s: %s", idx, exc.stderr or exc)


def is_running_as_admin() -> bool:
    import ctypes

    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False
