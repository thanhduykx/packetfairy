# Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
"""Security-Lab suite integration manifest for PacketFairy, HandshakeHunter, and TimeMachine-NG."""
from __future__ import annotations

from pathlib import Path

SUITE_NAME = "security-lab"

_TOOLS = (
    {
        "id": "handshake-hunter",
        "name": "HandshakeHunter",
        "role": "Wi-Fi WPA/WPA2 handshake capture & audit",
        "folder": "HandshakeHunter",
    },
    {
        "id": "timemachine-ng",
        "name": "TimeMachine-NG",
        "role": "System/network snapshot, rollback & forensics",
        "folder": "TimeMachine-NG",
    },
    {
        "id": "packetfairy",
        "name": "PacketFairy",
        "role": "LAN ARP-MITM, HTTP/HTTPS fake-cert tampering & throttling",
        "folder": "PacketFairy",
        "entrypoint": "run.py",
    },
)


def _probe_folder(path: Path) -> str:
    try:
        return "available" if path.is_dir() else "missing"
    except OSError:
        return "restricted"


def get_lab_manifest(project_root: Path | None = None) -> dict:
    """Return the security-lab integration manifest and sibling tool availability."""
    root = project_root or Path(__file__).resolve().parent.parent
    parent = root.parent

    tools = []
    for spec in _TOOLS:
        target = root if spec["folder"] == "PacketFairy" else parent / spec["folder"]
        tools.append(
            {
                "id": spec["id"],
                "name": spec["name"],
                "role": spec["role"],
                "path": str(target),
                "status": _probe_folder(target),
                "entrypoint": spec.get("entrypoint", ""),
            }
        )

    return {
        "suite": SUITE_NAME,
        "tools": tools,
        "capabilities": [
            "arp-mitm",
            "http-meme-swap",
            "http-js-inject",
            "https-fake-cert-proxy",
            "traffic-throttle",
        ],
    }
