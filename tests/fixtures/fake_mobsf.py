"""Offline stand-in for a local MobSF launcher (`mobsf 127.0.0.1:PORT`).

Implements just enough of the REST API (scans / upload / scan / report_json) for nicholei's
auto-orchestration tests, and enforces the API key passed through MOBSF_API_KEY like real MobSF.
Every request is appended to $FAKE_MOBSF_LOG so tests can assert what happened.
"""

import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST, PORT = sys.argv[1].rsplit(":", 1)

# Simulate MobSF's first-run deadlock: alive, silent, never serving - but only on the first start.
HANG_MARKER = os.environ.get("FAKE_MOBSF_HANG_ONCE")
if HANG_MARKER and not Path(HANG_MARKER).exists():
    Path(HANG_MARKER).write_text("hung once", encoding="utf-8")
    print("first start: pretending to deadlock", flush=True)
    while True:
        time.sleep(60)
KEY = os.environ["MOBSF_API_KEY"]
REPORT = json.loads((Path(__file__).parent / "mobsf_report_android.json").read_text(encoding="utf-8"))
LOG = os.environ.get("FAKE_MOBSF_LOG")


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _record(self):
        if LOG:
            with open(LOG, "a", encoding="utf-8") as fh:
                fh.write(f"{self.command} {self.path}\n")

    def _authorized(self):
        if self.headers.get("Authorization") != KEY:
            self._send(401, {"error": "You are unauthorized to make this request."})
            return False
        return True

    def do_GET(self):
        self._record()
        if self._authorized() and self.path.startswith("/api/v1/scans"):
            self._send(200, {"content": [], "count": 0, "num_pages": 1})

    def do_POST(self):
        self._record()
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        if not self._authorized():
            return
        if self.path == "/api/v1/upload":
            self._send(200, {"file_name": "demo.apk", "hash": "feedface", "scan_type": "apk"})
        elif self.path == "/api/v1/scan":
            self._send(200, REPORT)
        elif self.path == "/api/v1/report_json":
            scanned = LOG and "POST /api/v1/scan\n" in Path(LOG).read_text(encoding="utf-8")
            self._send(200, REPORT) if scanned else self._send(404, {"report": "Report not Found"})
        else:
            self._send(404, {"error": "not found"})

    def log_message(self, *a):
        pass


ThreadingHTTPServer((HOST, int(PORT)), Handler).serve_forever()
