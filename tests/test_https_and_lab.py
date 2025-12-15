# Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
"""End-to-end tests for fake-cert HTTPS MITM, generated meme asset, and security-lab manifest."""
from __future__ import annotations

import socket
import ssl
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from packetfairy.engine.cert_authority import CertAuthority
from packetfairy.engine.https_proxy import HttpsMitmProxy
from packetfairy.engine.models import Device, Spells
from packetfairy.engine.payloads import TROLL_JS, gunzip, gzip_bytes, load_meme
from packetfairy.lab import get_lab_manifest
from packetfairy.web.app import create_app


class _StubEngine:
    def __init__(self, spells: Spells, ca: CertAuthority) -> None:
        self.spells = spells
        self.ca = ca
        self.logs: list[str] = []
        self._devices = {"127.0.0.1": Device(ip="127.0.0.1", mac="aa:bb:cc:dd:ee:ff", spells=spells)}

    def get_target(self, ip: str) -> Device | None:
        if ip == "127.0.0.1" and self.spells != Spells():
            return Device(ip=ip, mac="aa:bb:cc:dd:ee:ff", spells=self.spells)
        return None

    def set_spells(self, ip: str, data: dict) -> None:
        self.spells = Spells.from_dict(data)

    def ca_cert_pem(self) -> bytes:
        return self.ca.ca_cert_pem()

    def log(self, msg: str) -> None:
        self.logs.append(msg)

    def state(self) -> dict:
        return {"admin": False, "running": True, "devices": [], "stats": {}, "log": self.logs}

    def scan(self) -> list[dict]:
        return []

    def stop(self) -> None:
        pass


class _UpstreamTlsServer:
    """Minimal local HTTPS origin server for loopback MITM verification."""

    def __init__(self, ca: CertAuthority, host_name: str, response_bytes: bytes) -> None:
        self.ca = ca
        self.host_name = host_name
        self.response_bytes = response_bytes
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        ctx = self.ca.get_ssl_context(self.host_name)
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(4096)
                    tls.sendall(self.response_bytes)
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


class TestMemeAndCertAuthority(unittest.TestCase):
    def test_generated_meme_is_valid_jpeg(self):
        data = load_meme()
        self.assertGreater(len(data), 10_000)
        self.assertTrue(data.startswith(b"\xff\xd8\xff"))

    def test_ca_mints_trusted_leaf_cert_for_dns_and_ip(self):
        with tempfile.TemporaryDirectory() as tmp:
            ca = CertAuthority(cert_dir=tmp)
            pem = ca.ca_cert_pem().decode("ascii")
            self.assertIn("BEGIN CERTIFICATE", pem)
            ctx_dns = ca.get_ssl_context("example.local")
            ctx_ip = ca.get_ssl_context("10.0.0.42")
            self.assertIsInstance(ctx_dns, ssl.SSLContext)
            self.assertIsInstance(ctx_ip, ssl.SSLContext)


class TestHttpsMitmProxy(unittest.TestCase):
    def _client_ssl_ctx(self, ca: CertAuthority) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        ctx.load_verify_locations(cadata=ca.ca_cert_pem().decode("ascii"))
        return ctx

    def test_transparent_tls_meme_swap(self):
        with tempfile.TemporaryDirectory() as tmp:
            ca = CertAuthority(cert_dir=tmp)
            upstream_resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: image/png\r\n"
                b"Content-Length: 7\r\n"
                b"Connection: close\r\n\r\n"
                b"FAKEPNG"
            )
            upstream = _UpstreamTlsServer(ca, "meme.test", upstream_resp)
            engine = _StubEngine(Spells(meme=True, js=False, https=True), ca)
            proxy = HttpsMitmProxy(
                engine,
                ca=ca,
                host="127.0.0.1",
                port=0,
                orig_dst_lookup=lambda _ip, _port: ("127.0.0.1", upstream.port),
                upstream_ssl_context=self._client_ssl_ctx(ca),
            )
            proxy.start()
            try:
                client_ctx = self._client_ssl_ctx(ca)
                with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=5) as raw:
                    with client_ctx.wrap_socket(raw, server_hostname="meme.test") as tls:
                        tls.sendall(b"GET /pic.png HTTP/1.1\r\nHost: meme.test\r\nConnection: close\r\n\r\n")
                        chunks = []
                        while True:
                            d = tls.recv(16384)
                            if not d:
                                break
                            chunks.append(d)
                full = b"".join(chunks)
                head, _, body = full.partition(b"\r\n\r\n")
                self.assertIn(b"Content-Type: image/jpeg", head)
                self.assertEqual(body, load_meme())
                self.assertEqual(proxy.stats["https_rewrites"], 1)
            finally:
                proxy.stop()
                upstream.close()

    def test_connect_proxy_gzipped_chunked_html_js_inject(self):
        with tempfile.TemporaryDirectory() as tmp:
            ca = CertAuthority(cert_dir=tmp)
            html = b"<html><head><title>Hi</title></head><body>ok</body></html>"
            gz = gzip_bytes(html)
            chunked = f"{len(gz):x}\r\n".encode() + gz + b"\r\n0\r\n\r\n"
            upstream_resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/html; charset=utf-8\r\n"
                b"Content-Encoding: gzip\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Connection: close\r\n\r\n" + chunked
            )
            upstream = _UpstreamTlsServer(ca, "troll.test", upstream_resp)
            engine = _StubEngine(Spells(meme=False, js=True, https=True), ca)
            proxy = HttpsMitmProxy(
                engine,
                ca=ca,
                host="127.0.0.1",
                port=0,
                upstream_ssl_context=self._client_ssl_ctx(ca),
            )
            proxy.start()
            try:
                client_ctx = self._client_ssl_ctx(ca)
                with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=5) as raw:
                    raw.sendall(f"CONNECT 127.0.0.1:{upstream.port} HTTP/1.1\r\nHost: troll.test\r\n\r\n".encode())
                    banner = raw.recv(1024)
                    self.assertIn(b"200 Connection Established", banner)
                    with client_ctx.wrap_socket(raw, server_hostname="troll.test") as tls:
                        tls.sendall(b"GET / HTTP/1.1\r\nHost: troll.test\r\nConnection: close\r\n\r\n")
                        chunks = []
                        while True:
                            d = tls.recv(16384)
                            if not d:
                                break
                            chunks.append(d)
                full = b"".join(chunks)
                head, _, body = full.partition(b"\r\n\r\n")
                self.assertIn(b"Content-Encoding: gzip", head)
                plain = gunzip(body)
                self.assertIn(TROLL_JS.encode("utf-8"), plain)
            finally:
                proxy.stop()
                upstream.close()

    def test_passthrough_when_https_spell_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            ca = CertAuthority(cert_dir=tmp)
            upstream_resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: image/png\r\n"
                b"Content-Length: 7\r\n"
                b"Connection: close\r\n\r\n"
                b"FAKEPNG"
            )
            upstream = _UpstreamTlsServer(ca, "safe.test", upstream_resp)
            engine = _StubEngine(Spells(meme=True, js=True, https=False), ca)
            proxy = HttpsMitmProxy(
                engine,
                ca=ca,
                host="127.0.0.1",
                port=0,
                orig_dst_lookup=lambda _ip, _port: ("127.0.0.1", upstream.port),
                upstream_ssl_context=self._client_ssl_ctx(ca),
            )
            proxy.start()
            try:
                client_ctx = self._client_ssl_ctx(ca)
                with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=5) as raw:
                    with client_ctx.wrap_socket(raw, server_hostname="safe.test") as tls:
                        tls.sendall(b"GET /pic.png HTTP/1.1\r\nHost: safe.test\r\nConnection: close\r\n\r\n")
                        full = tls.recv(16384)
                _, _, body = full.partition(b"\r\n\r\n")
                self.assertEqual(body, b"FAKEPNG")
                self.assertEqual(proxy.stats["https_rewrites"], 0)
            finally:
                proxy.stop()
                upstream.close()

    def test_passthrough_chunked_response_strips_te_and_sets_content_length(self):
        with tempfile.TemporaryDirectory() as tmp:
            ca = CertAuthority(cert_dir=tmp)
            payload_json = b'{"ok":true,"msg":"hello"}'
            chunked = f"{len(payload_json):x}\r\n".encode() + payload_json + b"\r\n0\r\n\r\n"
            upstream_resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Connection: close\r\n\r\n" + chunked
            )
            upstream = _UpstreamTlsServer(ca, "api.test", upstream_resp)
            engine = _StubEngine(Spells(meme=True, js=True, https=True), ca)
            proxy = HttpsMitmProxy(
                engine,
                ca=ca,
                host="127.0.0.1",
                port=0,
                orig_dst_lookup=lambda _ip, _port: ("127.0.0.1", upstream.port),
                upstream_ssl_context=self._client_ssl_ctx(ca),
            )
            proxy.start()
            try:
                client_ctx = self._client_ssl_ctx(ca)
                with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=5) as raw:
                    with client_ctx.wrap_socket(raw, server_hostname="api.test") as tls:
                        tls.sendall(b"GET /data.json HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\n\r\n")
                        chunks = []
                        while True:
                            d = tls.recv(16384)
                            if not d:
                                break
                            chunks.append(d)
                full = b"".join(chunks)
                head, _, body = full.partition(b"\r\n\r\n")
                self.assertNotIn(b"Transfer-Encoding", head)
                self.assertIn(f"Content-Length: {len(payload_json)}".encode(), head)
                self.assertEqual(body, payload_json)
            finally:
                proxy.stop()
                upstream.close()


class TestTransparentHttpsNat(unittest.TestCase):
    def test_forward_nat_and_return_unnat(self):
        from pydivert import Packet
        from packetfairy.engine.interceptor import Interceptor
        from test_engine import FakeDivert, build_tcp_packet

        class _NatEngine:
            our_ip = "192.168.1.10"
            https_proxy_port = 8443

            def target_ips(self):
                return {"192.168.1.50"}

            def get_target(self, ip):
                if ip == "192.168.1.50":
                    return Device(ip=ip, mac="aa", spells=Spells(meme=True, https=True))
                return None

            def log(self, _msg):
                pass

        inter = Interceptor(_NatEngine())
        fwd_divert = FakeDivert()
        ret_divert = FakeDivert()

        syn = build_tcp_packet("192.168.1.50", 55555, "93.184.216.34", 443, 100, 0, b"")
        inter._handle(Packet(syn), fwd_divert)
        self.assertEqual(len(fwd_divert.sent), 1)
        redirected = Packet(fwd_divert.sent[0])
        self.assertEqual(redirected.ipv4.dst_addr, "192.168.1.10")
        self.assertEqual(redirected.tcp.dst_port, 8443)

        syn_ack = build_tcp_packet("192.168.1.10", 8443, "192.168.1.50", 55555, 200, 101, b"")
        handled = inter._handle_https_return(Packet(syn_ack), ret_divert)
        self.assertTrue(handled)
        self.assertEqual(len(ret_divert.sent), 1)
        unnatted = Packet(ret_divert.sent[0])
        self.assertEqual(unnatted.ipv4.src_addr, "93.184.216.34")
        self.assertEqual(unnatted.tcp.src_port, 443)


class TestConcurrentCaMinting(unittest.TestCase):
    def test_concurrent_leaf_minting_is_thread_safe(self):
        from concurrent.futures import ThreadPoolExecutor

        with tempfile.TemporaryDirectory() as tmp:
            ca = CertAuthority(cert_dir=tmp)
            with ThreadPoolExecutor(max_workers=8) as pool:
                futs = [pool.submit(ca.get_ssl_context, "race.test") for _ in range(8)]
                futs += [pool.submit(ca._mint_leaf_pem, "race.test") for _ in range(8)]
                for f in futs:
                    f.result()
            self.assertTrue((Path(tmp) / "hosts").exists())


class TestWebAndLabApi(unittest.TestCase):
    def test_ca_meme_and_lab_endpoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            ca = CertAuthority(cert_dir=tmp)
            engine = _StubEngine(Spells(), ca)
            app = create_app(engine)
            client = app.test_client()

            r_ca = client.get("/api/ca.crt")
            self.assertEqual(r_ca.status_code, 200)
            self.assertIn(b"BEGIN CERTIFICATE", r_ca.data)

            r_meme = client.get("/api/meme")
            self.assertEqual(r_meme.status_code, 200)
            self.assertTrue(r_meme.data.startswith(b"\xff\xd8\xff"))

            r_lab = client.get("/api/lab")
            self.assertEqual(r_lab.status_code, 200)
            payload = r_lab.get_json()
            self.assertEqual(payload["suite"], "security-lab")
            names = {t["name"] for t in payload["tools"]}
            self.assertEqual(names, {"HandshakeHunter", "TimeMachine-NG", "PacketFairy"})

            manifest = get_lab_manifest()
            pf = next(t for t in manifest["tools"] if t["name"] == "PacketFairy")
            self.assertEqual(pf["status"], "available")


if __name__ == "__main__":
    unittest.main(verbosity=2)
