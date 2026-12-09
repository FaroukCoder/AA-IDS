"""Real HTTP requests against the dashboard handler: cross-site and rebinding attempts fail."""
import http.client
import http.server
import json
import threading
import time

import pytest

from ..visualizer import ws_server

GOOD_HOST = f"localhost:{ws_server.HTTP_PORT}"
GOOD_ORIGIN = f"http://{GOOD_HOST}"


@pytest.fixture(scope="module")
def server():
    calls = []
    ws_server.register_run_handler(lambda payload: calls.append(payload))
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ws_server._QuietHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], calls
    srv.shutdown()


def _req(port, method, path, headers, body=b""):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.putrequest(method, path, skip_host=True)
    for k, v in headers.items():
        c.putheader(k, v)
    c.putheader("Content-Length", str(len(body)))
    c.endheaders(body)
    return c.getresponse().status


JSON = {"Host": GOOD_HOST, "Content-Type": "application/json"}


def test_same_origin_run_is_accepted(server):
    port, calls = server
    before = len(calls)
    assert _req(port, "POST", "/api/run", {**JSON, "Origin": GOOD_ORIGIN}, b'{"ip": "1.2.3.4"}') == 200
    deadline = time.time() + 2
    while len(calls) == before and time.time() < deadline:
        time.sleep(0.01)
    assert calls[-1] == {"ip": "1.2.3.4"}


@pytest.mark.parametrize("headers,status", [
    ({**JSON, "Origin": "https://evil.example"}, 403),                 # cross-site
    ({"Host": "evil.example:8765", "Content-Type": "application/json"}, 403),  # DNS rebinding
    ({"Host": GOOD_HOST, "Content-Type": "text/plain"}, 415),          # no-preflight simple POST
])
def test_hostile_posts_rejected(server, headers, status):
    port, calls = server
    before = len(calls)
    assert _req(port, "POST", "/api/run", headers, b"{}") == status
    assert len(calls) == before


def test_oversized_body_rejected(server):
    port, _ = server
    body = json.dumps({"x": "a" * (ws_server.MAX_BODY_BYTES + 1)}).encode()
    assert _req(port, "POST", "/api/run", JSON, body) == 413


def test_history_not_readable_cross_site(server):
    port, _ = server
    assert _req(port, "GET", "/api/history", {"Host": GOOD_HOST, "Origin": "https://evil.example"}) == 403
    assert _req(port, "GET", "/api/history", {"Host": GOOD_HOST}) == 200


def test_non_web_files_not_served(server):
    port, _ = server
    assert _req(port, "GET", "/assets/setup.exe", {"Host": GOOD_HOST}) == 404
    assert _req(port, "GET", "/index.html", {"Host": GOOD_HOST}) == 200
