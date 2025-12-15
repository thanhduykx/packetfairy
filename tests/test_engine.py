# Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
"""Unit tests for the parts of PacketFairy that do not need a real LAN."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from packetfairy.engine.flow_state import FlowTable
from packetfairy.engine.interceptor import _insert_js_bytes, _parse_http_head, _replace_content_length
from packetfairy.engine.models import Spells
from packetfairy.engine.payloads import TROLL_JS


class TestFlowTable(unittest.TestCase):
    def test_no_edits(self):
        ft = FlowTable()
        key = ("a", 1, "b", 2)
        self.assertEqual(ft.shift_seq(key, 100), 100)

    def test_single_edit_shifts_later_packets(self):
        ft = FlowTable()
        key = ("a", 1, "b", 2)
        ft.record(key, boundary=200, delta=50)
        self.assertEqual(ft.shift_seq(key, 100), 100)  # before edit point
        self.assertEqual(ft.shift_seq(key, 250), 300)  # after edit point
        self.assertEqual(ft.shift_seq(key, 200), 250)  # exactly at boundary

    def test_ack_uses_reverse_stream(self):
        ft = FlowTable()
        fwd = ("srv", 80, "vic", 5)
        rev = ("vic", 5, "srv", 80)
        ft.record(fwd, boundary=1000, delta=-200)
        # The victim counts the *transformed* stream: an ack of 800 (T-space)
        # maps back to 1000 in the server's O-space.
        self.assertEqual(ft.shift_ack(rev, 800), 1000)
        self.assertEqual(ft.shift_ack(rev, 799), 799)
        self.assertEqual(ft.shift_ack(rev, 900), 1100)

    def test_multiple_edits_accumulate(self):
        ft = FlowTable()
        key = ("a", 1, "b", 2)
        ft.record(key, 100, 10)
        ft.record(key, 200, -5)
        self.assertEqual(ft.shift_seq(key, 50), 50)
        self.assertEqual(ft.shift_seq(key, 150), 160)
        self.assertEqual(ft.shift_seq(key, 250), 255)


class TestHttpHelpers(unittest.TestCase):
    HEAD = b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: 100\r\n\r\n"

    def test_parse_head(self):
        head, headers, body = _parse_http_head(self.HEAD + b"x" * 100)
        self.assertEqual(headers["content-type"], "image/jpeg")
        self.assertEqual(headers["content-length"], "100")
        self.assertEqual(len(body), 100)

    def test_parse_head_rejects_non_http(self):
        self.assertIsNone(_parse_http_head(b"GET / HTTP/1.1\r\n\r\n"))
        self.assertIsNone(_parse_http_head(b"hello"))

    def test_replace_content_length(self):
        head = _replace_content_length(self.HEAD, 42)
        _, headers, _ = _parse_http_head(head + b"y" * 42)
        self.assertEqual(headers["content-length"], "42")

    def test_insert_js_after_head(self):
        html = b"<html><head><title>t</title></head><body>hi</body></html>"
        out = _insert_js_bytes(html)
        self.assertIn(TROLL_JS.encode(), out)
        self.assertTrue(out.startswith(b"<html><head>" + TROLL_JS.encode()[:5]))

    def test_insert_js_no_tag(self):
        self.assertIsNone(_insert_js_bytes(b"plain text"))


class TestSpells(unittest.TestCase):
    def test_roundtrip(self):
        s = Spells.from_dict({"meme": True, "js": False, "throttle_kbps": "128"})
        self.assertTrue(s.meme)
        self.assertFalse(s.js)
        self.assertEqual(s.throttle_kbps, 128)

    def test_negative_throttle_clamped(self):
        self.assertEqual(Spells.from_dict({"throttle_kbps": -5}).throttle_kbps, 0)


class FakeEngine:
    """Bare engine stub for interceptor tests."""

    def __init__(self, spells):
        self.spells = spells
        self.logs = []

    def target_ips(self):
        return {"192.168.1.50"}

    def get_target(self, ip):
        if ip == "192.168.1.50":
            from packetfairy.engine.models import Device

            return Device(ip=ip, mac="aa", spells=self.spells)
        return None

    def log(self, msg):
        self.logs.append(msg)


class FakeDivert:
    def __init__(self):
        self.sent = []

    def send(self, packet, recalculate_checksum=True):
        self.sent.append(bytes(packet.raw))


def build_tcp_packet(src, sport, dst, dport, seq, ack, payload: bytes) -> bytes:
    import socket
    import struct

    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, 0x18, 64240, 0, 0) + payload
    total = 20 + len(tcp)
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, 6, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    return ip + tcp


class TestInterceptorMeme(unittest.TestCase):
    def _make(self, payload, seq=1000, ack=500):
        from pydivert import Packet
        from packetfairy.engine.models import Spells
        from packetfairy.engine.interceptor import Interceptor

        engine = FakeEngine(Spells(meme=True, js=False, throttle_kbps=0))
        inter = Interceptor(engine)
        divert = FakeDivert()
        raw = build_tcp_packet("93.184.1.1", 80, "192.168.1.50", 54321, seq, ack, payload)
        packet = Packet(raw)
        return inter, divert, packet, engine

    def test_meme_replaces_single_packet_response(self):
        from pydivert import Packet as P
        from packetfairy.engine.interceptor import _replace_content_length
        from packetfairy.engine.payloads import load_meme

        body = b"IMGDATA" * 7 + b"!"  # exactly 50 bytes
        head = b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: 50\r\n\r\n"
        inter, divert, packet, engine = self._make(head + body)
        key = ("93.184.1.1", 80, "192.168.1.50", 54321)
        consumed = inter._cast_content_spells(packet, key, engine.spells, divert)
        self.assertTrue(consumed)
        self.assertTrue(divert.sent)
        # All emitted segments reassemble to the rewritten stream.
        stream = b"".join(P(raw).payload for raw in divert.sent)
        expected = _replace_content_length(head, len(load_meme())) + load_meme()
        self.assertEqual(stream, expected)
        # Flow delta recorded: new region length - original region length (O-space).
        edits = inter.flow_table._edits[key]
        self.assertEqual(len(edits), 1)
        self.assertEqual(edits[0][1], len(expected) - (len(head) + len(body)))
        self.assertEqual(edits[0][0], 1000 + len(head) + len(body))  # O-space boundary

    def test_multi_packet_response_is_buffered_then_rewritten(self):
        from packetfairy.engine.interceptor import _replace_content_length
        from packetfairy.engine.payloads import load_meme

        head = b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: 100\r\n\r\n"
        inter, divert, packet, engine = self._make(head + b"A" * 10, seq=1000)
        key = ("93.184.1.1", 80, "192.168.1.50", 54321)
        self.assertTrue(inter._cast_content_spells(packet, key, engine.spells, divert))
        self.assertEqual(len(divert.sent), 0)  # nothing yet: buffering

        rest = build_tcp_packet("93.184.1.1", 80, "192.168.1.50", 54321, 1057, 500, b"B" * 90)
        from pydivert import Packet as P

        self.assertTrue(inter._cast_content_spells(P(rest), key, engine.spells, divert))
        self.assertTrue(divert.sent)
        stream = b"".join(P(raw).payload for raw in divert.sent)
        self.assertEqual(stream, _replace_content_length(head, len(load_meme())) + load_meme())
        self.assertEqual(P(divert.sent[0]).tcp.seq_num, 1000)

    def test_retransmission_is_swallowed(self):
        payload = b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: 4\r\n\r\nABCD"
        inter, divert, packet, engine = self._make(payload)
        key = ("93.184.1.1", 80, "192.168.1.50", 54321)
        self.assertTrue(inter._cast_content_spells(packet, key, engine.spells, divert))
        n_sent = len(divert.sent)
        self.assertTrue(inter._cast_content_spells(packet, key, engine.spells, divert))
        self.assertEqual(len(divert.sent), n_sent)  # retransmit swallowed


class TestInterceptorJs(unittest.TestCase):
    def test_js_injected_into_html(self):
        from packetfairy.engine.payloads import TROLL_JS
        from packetfairy.engine.models import Spells
        from packetfairy.engine.interceptor import Interceptor
        from pydivert import Packet

        engine = FakeEngine(Spells(meme=False, js=True, throttle_kbps=0))
        inter = Interceptor(engine)
        divert = FakeDivert()
        html = b"<html><head><title>x</title></head><body>hello</body></html>"
        payload = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: "
            + str(len(html)).encode() + b"\r\n\r\n" + html
        )
        raw = build_tcp_packet("93.184.1.1", 80, "192.168.1.50", 54321, 2000, 500, payload)
        key = ("93.184.1.1", 80, "192.168.1.50", 54321)
        self.assertTrue(inter._cast_content_spells(Packet(raw), key, engine.spells, divert))
        self.assertTrue(divert.sent)
        stream = b"".join(Packet(r).payload for r in divert.sent)
        self.assertIn(TROLL_JS.encode(), stream)
        # Content-Length must have been fixed up to the new body size
        head, headers, _ = _parse_http_head(stream)
        self.assertEqual(int(headers["content-length"]), len(_insert_js_bytes(html)))


class TestIdentify(unittest.TestCase):
    def test_clean_host(self):
        from packetfairy.engine.identify import _clean_host

        self.assertEqual(_clean_host("iPhone.local."), "iphone")
        self.assertEqual(_clean_host("DESKTOP-ABC.lan"), "desktop-abc")
        self.assertEqual(_clean_host("net.fpt."), "net.fpt")

    def test_vendor_lookup(self):
        from packetfairy.engine.identify import vendor_for_mac

        self.assertIn("Raspberry", vendor_for_mac("b8:27:eb:00:00:01"))
        self.assertEqual(vendor_for_mac("00:00:00:00:00:00"), "")
        self.assertEqual(vendor_for_mac(""), "")

    def test_identify_returns_shape(self):
        from packetfairy.engine import identify as I
        from unittest.mock import patch

        with patch.object(I, "_reverse_dns", return_value="mybox"), \
             patch.object(I, "_netbios", return_value=""), \
             patch.object(I, "_mdns", return_value=""):
            info = I.identify("192.168.1.50", "b8:27:eb:00:00:01")
        self.assertEqual(info["hostname"], "mybox")
        self.assertIn("Raspberry", info["vendor"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
