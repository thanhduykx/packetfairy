# Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
"""On-the-fly X.509 Root CA and per-host leaf certificate minter for HTTPS MITM."""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import re
import ssl
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

_DEFAULT_CERTS_DIR = Path(__file__).resolve().parent.parent / "certs"


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _safe_filename(host: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", host)[:64] or "default"
    digest = hashlib.sha256(host.encode("utf-8")).hexdigest()[:10]
    return f"{cleaned}_{digest}.pem"


class CertAuthority:
    """Manages the PacketFairy Root CA and mints leaf TLS contexts on demand."""

    def __init__(
        self,
        cert_dir: Path | str | None = None,
        common_name: str = "PacketFairy Root CA",
    ) -> None:
        self.cert_dir = Path(cert_dir) if cert_dir is not None else _DEFAULT_CERTS_DIR
        self.hosts_dir = self.cert_dir / "hosts"
        self.common_name = common_name
        self._lock = threading.RLock()
        self._ctx_cache: dict[str, ssl.SSLContext] = {}

        self.cert_dir.mkdir(parents=True, exist_ok=True)
        self.hosts_dir.mkdir(parents=True, exist_ok=True)

        self.ca_cert_path = self.cert_dir / "ca.crt"
        self.ca_key_path = self.cert_dir / "ca.key"

        self._ca_key, self._ca_cert = self._load_or_create_ca()

    def _load_or_create_ca(self) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
        if self.ca_cert_path.exists() and self.ca_key_path.exists():
            key = serialization.load_pem_private_key(
                self.ca_key_path.read_bytes(), password=None
            )
            cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
            return key, cert

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PacketFairy Security Lab"),
                x509.NameAttribute(NameOID.COMMON_NAME, self.common_name),
            ]
        )
        now = _utc_now()
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )

        self.ca_key_path.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        self.ca_cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return key, cert

    def ca_cert_pem(self) -> bytes:
        """Return the Root CA certificate in PEM format."""
        return self._ca_cert.public_bytes(serialization.Encoding.PEM)

    def _mint_leaf_pem(self, host: str) -> Path:
        with self._lock:
            pem_path = self.hosts_dir / _safe_filename(host)
            if pem_path.exists():
                return pem_path

            leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            now = _utc_now()
            try:
                ip_obj = ipaddress.ip_address(host)
                san = x509.SubjectAlternativeName([x509.IPAddress(ip_obj)])
            except ValueError:
                san = x509.SubjectAlternativeName([x509.DNSName(host)])

            cert = (
                x509.CertificateBuilder()
                .subject_name(
                    x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])])
                )
                .issuer_name(self._ca_cert.subject)
                .public_key(leaf_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(days=1))
                .not_valid_after(now + dt.timedelta(days=365))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(san, critical=False)
                .add_extension(
                    x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                    critical=False,
                )
                .add_extension(
                    x509.AuthorityKeyIdentifier.from_issuer_public_key(
                        self._ca_key.public_key()
                    ),
                    critical=False,
                )
                .sign(self._ca_key, hashes.SHA256())
            )

            pem_bytes = (
                leaf_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.TraditionalOpenSSL,
                    encryption_algorithm=serialization.NoEncryption(),
                )
                + cert.public_bytes(serialization.Encoding.PEM)
                + self.ca_cert_pem()
            )
            tmp_path = pem_path.with_suffix(".tmp")
            tmp_path.write_bytes(pem_bytes)
            tmp_path.replace(pem_path)
            return pem_path

    def get_ssl_context(self, server_name: str | None) -> ssl.SSLContext:
        """Return a server SSLContext with a dynamically minted cert for server_name."""
        host = (server_name or "").strip().lower() or "localhost"
        with self._lock:
            cached = self._ctx_cache.get(host)
            if cached is not None:
                return cached

            pem_path = self._mint_leaf_pem(host)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(certfile=str(pem_path))
            self._ctx_cache[host] = ctx
            return ctx
