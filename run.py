# Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
"""PacketFairy — MITM "phép thuật" cho LAN (Windows).

Usage (Run as Administrator):
    .venv\\Scripts\\python run.py [--port 8000]
"""
import argparse
import atexit
import logging
import sys

from packetfairy.engine.engine import PacketFairy
from packetfairy.web.app import create_app


def main() -> None:
    parser = argparse.ArgumentParser(description="PacketFairy — LAN MITM wizard")
    parser.add_argument("--port", type=int, default=8000, help="Dashboard port (default 8000)")
    parser.add_argument("--debug", action="store_true", help="Flask debug mode")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logging.getLogger("scapy").setLevel(logging.ERROR)
    logging.getLogger("werkzeug").setLevel(logging.WARNING)

    engine = PacketFairy()
    atexit.register(engine.shutdown)

    app = create_app(engine)
    print(f"[*] PacketFairy dashboard: http://0.0.0.0:{args.port}")
    app.run(host="0.0.0.0", port=args.port, debug=args.debug, threaded=True)


if __name__ == "__main__":
    sys.exit(main())
