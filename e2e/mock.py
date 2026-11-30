"""Fake leaf Traefik API for the security and chaos E2E scenarios.

No logs, PID files or fixtures are written by the mock itself. The active mode
can be changed while the process runs by rewriting TP_MOCK_MODE_FILE. Chaos
modes: refuse (no listener -> TCP connection refused), malformed/truncated
(HTTP 200 with undecodable JSON), slow (sleep past connTimeout) and unsupported
(a router with a weighted service that produces a steady-state WARN).

Policy modes (backward compatible, all additive): middleware (S1 passthrough),
mw-multifield (A1: a definition that sets retry AND forwardAuth), mw-chain
(N5/N1: chains - one nested, one losing a bare-name collision) and
maxrouters-<n> (A3/N2: a leaf with n publishable routers plus the @internal
baseline, generated on the fly).

Every request is reported as "path=<path> token_present=<bool>" so a scenario
can prove where the auth credential arrived and where it did not (B1: the
plain-HTTP webPort probe). The token itself is never printed.
"""

import http.server
import os
import socketserver
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
FIXTURE = open(os.path.join(ROOT, "rawdata.json"), "rb").read()
MIDDLEWARE_FIXTURE = open(os.path.join(ROOT, "rawdata-middleware.json"), "rb").read()
MULTIFIELD_FIXTURE = open(os.path.join(ROOT, "rawdata-multifield.json"), "rb").read()
CHAIN_FIXTURE = open(os.path.join(ROOT, "rawdata-chain.json"), "rb").read()
UNSUPPORTED_FIXTURE = open(os.path.join(ROOT, "rawdata-unsupported.json"), "rb").read()
MODE_FILE = os.environ.get("TP_MOCK_MODE_FILE")
MODE = os.environ.get("TP_MOCK_MODE", "default")
PORT = int(os.environ.get("TP_MOCK_PORT", "18080"))
SLOW_SECONDS = float(os.environ.get("TP_MOCK_SLOW_SECONDS", "2"))
TOKEN = os.environ.get("TP_E2E_TOKEN", "")

# Both bodies carry HTTP 200: the provider must fail on JSON decoding, not on
# the status code. The truncated one is a valid prefix cut inside an object.
MALFORMED = b'not-json\n{{{ "routers": '
TRUNCATED = b'{"routers":{"whoami@file":{"entryPoints":["web"],"service":'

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


# N2: every real leaf also carries @internal routers (api, dashboard, ping);
# the generator adds ten so the maxrouters scenarios prove they do not count
# against maxRouters -- the 500-router control is 510 map entries.
INTERNAL_ROUTER_COUNT = 10


def many_routers(count):
    """A leaf with `count` publishable routers plus the @internal baseline."""
    routers, services = [], []
    for i in range(count):
        name = "r%03d@file" % i
        routers.append(
            '"%s":{"entryPoints":["web"],"service":"%s",'
            '"rule":"Host(`r%03d.example.com`)","status":"enabled"}' % (name, name, i)
        )
        services.append(
            '"%s":{"loadBalancer":{"servers":[{"url":"http://127.0.0.1:1/"}]}}' % name
        )
    for i in range(INTERNAL_ROUTER_COUNT):
        routers.append(
            '"extra%02d@internal":{"entryPoints":["traefik"],"service":"api@internal",'
            '"rule":"PathPrefix(`/extra%02d`)","status":"enabled"}' % (i, i)
        )
    return ('{"routers":{' + ",".join(routers)
            + '},"services":{' + ",".join(services) + "}}").encode()


def body_for(current):
    """The rawdata body of a mode, or None when the mode is not a body mode."""
    if current == "s2-host":
        return S2_HOST
    if current == "s4-secure":
        return S4_SECURE
    if current == "middleware":
        return MIDDLEWARE_FIXTURE
    if current == "mw-multifield":
        return MULTIFIELD_FIXTURE
    if current == "mw-chain":
        return CHAIN_FIXTURE
    if current == "unsupported":
        return UNSUPPORTED_FIXTURE
    if current == "malformed":
        return MALFORMED
    if current == "truncated":
        return TRUNCATED
    if current.startswith("maxrouters-"):
        return many_routers(int(current.split("-", 1)[1]))
    return None


class Handler(http.server.BaseHTTPRequestHandler):
    def answer(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        current = mode()
        # Never the token itself, only whether it was present on this hop.
        print(
            "path=%s token_present=%s"
            % (self.path, bool(TOKEN) and self.headers.get("X-Provider-Token") == TOKEN),
            flush=True,
        )
        if self.path != "/api/rawdata":
            return self.answer(404, b'{"error":"not found"}')
        if current == "slow":
            time.sleep(SLOW_SECONDS)
            return self.answer(200, FIXTURE)
        if current == "down":
            return self.answer(500, b'{"error":"mock disabled"}')
        body = body_for(current)
        if body is not None:
            return self.answer(200, body)
        return self.answer(200, FIXTURE)

    def log_message(self, fmt, *args):
        pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def new_server():
    server = Server(("127.0.0.1", PORT), Handler)
    # handle_request() must return often enough to observe a mode switch.
    server.timeout = 0.2

    return server


server = new_server()
while True:
    if mode() == "refuse":
        # Closing the listening socket makes every connection attempt fail
        # with ECONNREFUSED, which is what a leaf that went away looks like.
        server.server_close()
        while mode() == "refuse":
            time.sleep(0.05)
        server = new_server()
        continue
    server.handle_request()
