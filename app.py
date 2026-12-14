"""
app.py - entry point.

The HTTP health server starts FIRST (so Render sees an open port and UptimeRobot
gets a 200 straight away), then the database and the IRC bot start in a background
thread. Slow work at startup (e.g. restoring data from Turso) can no longer make the
site look "down".

Render settings:
    Build command:  pip install -r requirements.txt
    Start command:  python app.py
"""
import json
import logging
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
log = logging.getLogger("habibi")

state = {"bot": None, "error": None}


class Health(BaseHTTPRequestHandler):
    def _respond(self, head_only=False):
        bot = state["bot"]
        if bot is None:
            info = {"status": "starting", "error": state["error"]}
        else:
            try:
                info = {"status": "ok", **bot.health()}
            except Exception as e:  # never let the health page fail
                info = {"status": "ok", "note": str(e)}
        body = json.dumps(info, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def do_GET(self):
        self._respond()

    def do_HEAD(self):
        self._respond(head_only=True)

    def log_message(self, *args):  # keep the logs quiet
        pass


def boot():
    from bot import HabibiBot
    from storage import Storage

    while True:
        try:
            store = Storage()
            bot = HabibiBot(store)
            state["bot"] = bot
            state["error"] = None
            bot.run_forever()
        except Exception as e:  # keep the service alive and try again
            state["bot"] = None
            state["error"] = f"{type(e).__name__}: {e}"
            log.exception("Bot crashed during startup, retrying in 30s")
            time.sleep(30)


def main():
    port = int(os.environ.get("PORT", "10000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Health)
    threading.Thread(target=server.serve_forever, daemon=True, name="health").start()
    log.info("Health server on port %s", port)
    boot()  # runs forever on the main thread


if __name__ == "__main__":
    main()
