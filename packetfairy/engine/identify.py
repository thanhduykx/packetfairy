# Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
"""Device identification: hostname (reverse DNS / NetBIOS / mDNS) and vendor (MAC OUI)."""
from __future__ import annotations

import logging
import os
import re
import socket
import struct
import subprocess
import urllib.request
from pathlib import Path

logger = logging.getLogger(__name__)

_ASSETS = Path(__file__).resolve().parent.parent / "assets"
_OUI_CACHE = _ASSETS / "oui.csv"
_OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"

# Offline fallback: well-known consumer prefixes (used only when the IEEE
# list has not been downloaded yet).
_FALLBACK_OUI = {
    "F01898": "Apple", "3C22FB": "Apple", "A483E7": "Apple", "F0766F": "Apple",
    "B8C75D": "Apple", "D0034B": "Apple", "E0F847": "Apple",
    "20BEB4": "Xiaomi", "64CC2E": "Xiaomi", "F8A45F": "Xiaomi", "4CFB45": "Xiaomi",
    "E86A64": "Huawei",
    "8C0C90": "Samsung", "FCC8D1": "Samsung", "A02195": "Samsung", "3017C8": "Samsung",
    "BC765E": "Samsung", "58562B": "Samsung",
    "30894A": "Intel", "F0B61E": "Intel", "7C7A91": "Intel", "A454D6": "Intel",
    "B0BE76": "TP-Link", "10FEED": "TP-Link", "50C7BF": "TP-Link", "98DAC4": "TP-Link",
    "C46E1F": "TP-Link", "AC84C6": "TP-Link",
    "D850E6": "ASUS", "F832E4": "ASUS", "2C56DC": "ASUS", "1C872C": "ASUS",
    "001A11": "Google",
    "3C286D": "Google", "F4F5D8": "Google", "94EB2C": "Google",
    "D4F547": "Amazon", "FCA183": "Amazon", "34D270": "Amazon",
    "00E04C": "Realtek", "001C42": "Parallels", "000C29": "VMware", "005056": "VMware",
    "00155D": "Microsoft (Hyper-V)", "001DD8": "Microsoft", "B827EB": "Raspberry Pi",
    "DCA632": "Raspberry Pi", "E45F01": "Raspberry Pi",
    "C0A5DD": "Sony", "FCF152": "Sony", "F8D0AC": "Sony",
    "A0A3B3": "Espressif (ESP)", "24A160": "Espressif (ESP)", "3C71BF": "Espressif (ESP)",
    "D8A01D": "Espressif (ESP)", "ECFABC": "Espressif (ESP)",
    "2C0BE9": "Cisco", "001B63": "Apple",
}

_vendor_cache: dict[str, str] | None = None
_vendor_lock = None


def _load_oui() -> dict[str, str]:
    """Load prefix->vendor map: cache file -> IEEE download -> embedded fallback."""
    global _vendor_cache, _vendor_lock
    if _vendor_cache is not None:
        return _vendor_cache
    import threading

    if _vendor_lock is None:
        _vendor_lock = threading.Lock()
    with _vendor_lock:
        if _vendor_cache is not None:
            return _vendor_cache
        mapping: dict[str, str] = {}
        text = ""
        if _OUI_CACHE.exists() and _OUI_CACHE.stat().st_size > 100_000:
            try:
                text = _OUI_CACHE.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                text = ""
        if not text:
            try:
                _ASSETS.mkdir(parents=True, exist_ok=True)
                req = urllib.request.Request(_OUI_URL, headers={"User-Agent": "Mozilla/5.0 (PacketFairy)"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    text = resp.read().decode("utf-8", errors="ignore")
                if len(text) > 100_000:
                    _OUI_CACHE.write_text(text, encoding="utf-8")
                    logger.info("IEEE OUI list cached (%d bytes)", len(text))
            except Exception as exc:
                logger.info("OUI download failed (%s) — using embedded fallback", exc)
                text = ""
        if text:
            for line in text.splitlines():
                parts = line.split(",")
                if len(parts) >= 3 and len(parts[1]) == 6:
                    prefix = parts[1].strip().upper()
                    org = parts[2].strip().strip('"')
                    if prefix and org:
                        mapping[prefix] = org
        if not mapping:
            mapping = dict(_FALLBACK_OUI)
            # normalise the fallback names to printable shape
            mapping = {k: v.replace("/", " / ").replace("?", "").strip() for k, v in mapping.items()}
        _vendor_cache = mapping
        return mapping


def vendor_for_mac(mac: str) -> str:
    """Look up the vendor (organization) for a MAC address. Returns '' if unknown."""
    if not mac or len(mac) < 8:
        return ""
    prefix = mac.replace(":", "").replace("-", "")[:6].upper()
    if prefix in ("000000", "FFFFFF"):
        return ""
    return _load_oui().get(prefix, "")


# ------------------------------------------------------------------ hostname
def _with_timeout(fn, timeout: float):
    from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(fn)
        try:
            return future.result(timeout=timeout)
        except (FutureTimeout, Exception):
            return None


def _clean_host(name: str) -> str:
    name = name.strip().strip(".").lower()
    if name.endswith(".local"):
        name = name[: -len(".local")]
    if name.endswith(".lan"):
        name = name[: -len(".lan")]
    return name.strip(".")


def _reverse_dns(ip: str) -> str:
    def query():
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            return _clean_host(host) or None
        except OSError:
            return None

    return _with_timeout(query, 1.5) or ""


def _netbios(ip: str) -> str:
    """Windows / Samba hosts: read the NetBIOS <00> unique name via nbtstat."""
    try:
        result = subprocess.run(
            ["nbtstat", "-A", ip], capture_output=True, text=True, timeout=4,
            encoding="utf-8", errors="ignore",
        )
    except Exception:
        return ""
    for line in result.stdout.splitlines():
        match = re.match(r"^\s*(\S+)\s+<00>\s+UNIQUE", line, re.IGNORECASE)
        if match:
            name = match.group(1).strip().lower()
            if name and name not in ("workgroup", "mshome"):
                return name
    return ""


def _mdns(ip: str, timeout: float = 1.2) -> str:
    """Ask the LAN for the reverse PTR via mDNS (224.0.0.251:5353). Phones/Apple/TV often answer."""
    try:
        from scapy.all import DNS, DNSQR, DNSRR, IP, UDP, raw as scapy_raw
    except Exception:
        return ""
    arpa = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    query = scapy_raw(IP(dst="224.0.0.251") / UDP(sport=5353, dport=5353) / DNS(id=0, qr=0, qd=DNSQR(qname=arpa, qtype="PTR")))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.settimeout(0.3)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        sock.sendto(query, ("224.0.0.251", 5353))
        deadline = timeout
        while deadline > 0:
            try:
                data, _ = sock.recvfrom(4096)
            except socket.timeout:
                deadline -= 0.3
                continue
            try:
                dns = DNS(data)
            except Exception:
                continue
            answers = []
            if dns.ancount and dns.an:
                answers = [dns.an] if dns.ancount == 1 else list(dns.an)
            for rr in answers:
                if getattr(rr, "type", None) == 12:  # PTR
                    target = rr.rdata.decode("utf-8", errors="ignore") if isinstance(rr.rdata, (bytes, bytearray)) else str(rr.rdata)
                    host = _clean_host(target)
                    if host:
                        return host
    except Exception:
        return ""
    finally:
        sock.close()
    return ""


def identify(ip: str, mac: str, timeout: float = 6.0) -> dict:
    """Best-effort identification: returns {'hostname': str, 'vendor': str}."""
    hostname = _reverse_dns(ip) or _netbios(ip) or _mdns(ip)
    vendor = vendor_for_mac(mac)
    return {"hostname": hostname or "", "vendor": vendor}
