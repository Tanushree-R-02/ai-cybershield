"""Starts the engine, the private local server and the desktop window."""
import os
import secrets
import socket
import sys
import threading
import time
from pathlib import Path

import uvicorn

from cybershield import system
from cybershield.api import create_app
from cybershield.engine import Shield


def main():
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))
    data = Path(os.environ.get("LOCALAPPDATA", Path.home() / ".local")) / "AICyberShield"
    shield = Shield(data)
    shield.context = system.context_lines
    last = shield.store.get("folder")
    if last:
        try:
            shield.protect(last)
        except (ValueError, OSError):
            pass

    def watch():
        while True:
            try:
                shield.evaluate()
            except Exception as error:  # keep protecting even if one pass fails
                shield.store.log("Detection error", str(error))
            time.sleep(1)

    threading.Thread(target=watch, daemon=True).start()

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))  # this computer only, random port
    port = sock.getsockname()[1]
    token = secrets.token_urlsafe(32)
    app = create_app(shield, token, port, base / "web")
    server = uvicorn.Server(uvicorn.Config(app, log_config=None, access_log=False))
    threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True).start()
    while not server.started:
        time.sleep(0.05)

    import webview
    webview.create_window("AI CyberShield", f"http://127.0.0.1:{port}/#{token}",
                          width=1200, height=780, min_size=(900, 600))
    webview.settings["ALLOW_DOWNLOADS"] = True
    webview.start()
    shield.stop()


if __name__ == "__main__":
    main()
