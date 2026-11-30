"""Fake leaf Traefik API for the security E2E scenarios.

No logs, PID files or fixtures are written by the mock itself. The active mode
can be changed while the process runs by rewriting TP_MOCK_MODE_FILE (used by
the staleTimeout scenario to take the leaf down).
"""

import http.server
import os
import socketserver

ROOT = os.path.dirname(os.path.abspath(__file__))
FIXTURE = open(os.path.join(ROOT, "rawdata.json"), "rb").read()
MIDDLEWARE_FIXTURE = open(os.path.join(ROOT, "rawdata-middleware.json"), "rb").read()
MODE_FILE = os.environ.get("TP_MOCK_MODE_FILE")
MODE = os.environ.get("TP_MOCK_MODE", "default")
PORT = int(os.environ.get("TP_MOCK_PORT", "18080"))

# Two routers used by the S2 policy scenarios: sso has a disallowed host, ok
# is the control that must always survive filtering.
S2_HOST = b'''{
  "routers": {
    "sso@file": {"entryPoints":["web"],"service":"sso@file",
      "rule":"Host(`sso.smartloft.eu`)","priority":10,"status":"enabled"},
    "ok@file": {"entryPoints":["web"],"service":"ok@file",
      "rule":"Host(`ok.example.com`)","priority":10,"status":"enabled"}
  },
  "services": {
    "sso@file": {"loadBalancer":{"servers":[{"url":"http://127.0.0.1:1/"}]}},
    "ok@file": {"loadBalancer":{"servers":[{"url":"http://127.0.0.1:1/"}]}}
  }
}'''

# One router on a plain entry point and one on a "secure" entry point; S4 must
# publish a TLS-terminating variant of the latter when secureEntryPoints is set.
S4_SECURE = b'''{
  "routers": {
    "plain@file": {"entryPoints":["web"],"service":"plain@file",
      "rule":"Host(`plain.example.com`)","status":"enabled"},
    "secure@file": {"entryPoints":["websecure"],"service":"secure@file",
      "rule":"Host(`secure.example.com`)","status":"enabled"}
  },
  "services": {
    "plain@file": {"loadBalancer":{"servers":[{"url":"http://127.0.0.1:1/"}]}},
    "secure@file": {"loadBalancer":{"servers":[{"url":"http://127.0.0.1:1/"}]}}
  }
}'''


def mode():
    if MODE_FILE and os.path.exists(MODE_FILE):
        with open(MODE_FILE) as handle:
            return handle.read().strip() or MODE
    return MODE


class Handler(http.server.BaseHTTPRequestHandler):
    def answer(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        current = mode()
        if self.path != "/api/rawdata":
            return self.answer(404, b'{"error":"not found"}')
        if current == "s2-host":
            return self.answer(200, S2_HOST)
        if current == "s4-secure":
            return self.answer(200, S4_SECURE)
        if current == "middleware":
            return self.answer(200, MIDDLEWARE_FIXTURE)
        if current == "down":
            return self.answer(500, b'{"error":"mock disabled"}')
        return self.answer(200, FIXTURE)

    def log_message(self, fmt, *args):
        pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


Server(("127.0.0.1", PORT), Handler).serve_forever()
