# Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
"""Domain models for PacketFairy."""
from dataclasses import dataclass, field


@dataclass
class Spells:
    """The set of "spells" cast on a victim device."""

    meme: bool = False          # replace HTTP/HTTPS images with the meme
    js: bool = False            # inject the troll countdown script into HTML pages
    throttle_kbps: int = 0      # download rate limit in kbit/s (0 = unlimited)
    https: bool = False         # enable fake-cert HTTPS MITM proxy tampering

    def as_dict(self) -> dict:
        return {
            "meme": self.meme,
            "js": self.js,
            "throttle_kbps": self.throttle_kbps,
            "https": self.https,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Spells":
        return cls(
            meme=bool(data.get("meme", False)),
            js=bool(data.get("js", False)),
            throttle_kbps=max(0, int(data.get("throttle_kbps", 0) or 0)),
            https=bool(data.get("https", False)),
        )


@dataclass
class Device:
    ip: str
    mac: str = ""
    hostname: str = ""
    vendor: str = ""
    is_gateway: bool = False
    poisoned: bool = False
    spells: Spells = field(default_factory=Spells)

    def as_dict(self) -> dict:
        return {
            "ip": self.ip,
            "mac": self.mac,
            "hostname": self.hostname,
            "vendor": self.vendor,
            "gateway": self.is_gateway,
            "poisoned": self.poisoned,
            "spells": self.spells.as_dict(),
        }
