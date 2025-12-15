# Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
"""Flask API + dashboard for PacketFairy."""
from __future__ import annotations

import logging

from flask import Flask, Response, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

from packetfairy.engine.payloads import load_meme
from packetfairy.lab import get_lab_manifest

logger = logging.getLogger(__name__)


def create_app(engine) -> Flask:
    app = Flask(__name__)
    app.config["engine"] = engine

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/favicon.ico")
    def favicon():
        return ("", 204)  # no favicon; keep the log clean

    @app.get("/api/state")
    def state():
        return jsonify(engine.state())

    @app.post("/api/scan")
    def scan():
        devices = engine.scan()
        return jsonify({"ok": True, "devices": devices})

    @app.post("/api/spells")
    def spells():
        data = request.get_json(silent=True) or {}
        ip = data.get("ip", "")
        try:
            engine.set_spells(ip, data.get("spells", {}))
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True})

    @app.post("/api/stop")
    def stop():
        engine.stop()
        return jsonify({"ok": True})

    @app.get("/api/ca.crt")
    def ca_cert():
        pem = engine.ca_cert_pem()
        return Response(
            pem,
            mimetype="application/x-x509-ca-cert",
            headers={"Content-Disposition": 'attachment; filename="PacketFairy-CA.crt"'},
        )

    @app.get("/api/meme")
    def meme():
        return Response(load_meme(), mimetype="image/jpeg")

    @app.get("/api/lab")
    def lab():
        return jsonify(get_lab_manifest())

    @app.errorhandler(HTTPException)
    def on_http_error(exc: HTTPException):
        # 404s (browser probes like /favicon.ico) are not errors; don't log them as crashes.
        logger.info("HTTP %s: %s %s", exc.code, request.method, request.path)
        return jsonify({"ok": False, "error": exc.description}), exc.code or 500

    @app.errorhandler(Exception)
    def on_error(exc):  # pragma: no cover
        if isinstance(exc, HTTPException):
            return on_http_error(exc)
        logger.exception("API error")
        return jsonify({"ok": False, "error": str(exc)}), 500

    return app
