"""End-to-end: run the server in a thread and talk to it over real sockets."""

import asyncio
import http.client
import json
import socket
import ssl
import threading
import urllib.request

import h2.config
import h2.connection
import h2.events
import pytest

from its_a_you_chrome.__main__ import make_ssl_context
from its_a_you_chrome.certs import ensure_certificate
from its_a_you_chrome.db import Store
from its_a_you_chrome.server import FingerprintServer
from its_a_you_chrome.web import App


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    data = tmp_path_factory.mktemp("data")
    cert, key = ensure_certificate(data)
    store = Store(data / "results.db")
    fp = FingerprintServer(App(store), make_ssl_context(cert, key))
    loop = asyncio.new_event_loop()
    started = threading.Event()
    holder = {}

    async def main():
        srv = await asyncio.start_server(fp.handle, "127.0.0.1", 0)
        holder["port"] = srv.sockets[0].getsockname()[1]
        holder["srv"] = srv
        started.set()
        async with srv:
            try:
                await srv.serve_forever()
            except asyncio.CancelledError:
                pass

    thread = threading.Thread(target=lambda: loop.run_until_complete(main()),
                              daemon=True)
    thread.start()
    started.wait(10)
    yield holder["port"], store
    loop.call_soon_threadsafe(holder["srv"].close)


def insecure():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def test_https_http1_json(server):
    port, store = server
    req = urllib.request.Request(f"https://localhost:{port}/json?x=1",
                                 headers={"X-Mixed-Case": "Yes"})
    with urllib.request.urlopen(req, context=insecure()) as resp:
        data = json.load(resp)
    assert data["http"]["version"] == "HTTP/1.1"
    assert ["X-Mixed-Case", "Yes"] in data["http"]["headers"]
    assert data["user_agent"].startswith("Python-urllib/")
    assert data["ja4"].startswith("t13d") and data["ja4"][8:10] == "00"  # no ALPN
    assert len(data["ja3_hash"]) == 32
    assert data["akamai_text"] is None
    assert data["tls"]["negotiated"]["version"] == "TLSv1.3"
    assert store.get(data["id"])["ja4"] == data["ja4"]


def test_plaintext_http1_post(server):
    port, store = server
    conn = http.client.HTTPConnection("127.0.0.1", port)
    conn.request("POST", "/anything", body=b"hello", headers={"Content-Type": "text/plain"})
    data = json.loads(conn.getresponse().read())
    assert data["tls"] is None and data["ja4"] is None
    assert data["http"]["method"] == "POST" and data["http"]["body_length"] == 5
    assert data["client_ip"] == "127.0.0.1"


def test_https_http2(server):
    port, store = server
    ctx = insecure()
    ctx.set_alpn_protocols(["h2"])
    sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port)),
                           server_hostname="localhost")
    assert sock.selected_alpn_protocol() == "h2"
    conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
    conn.initiate_connection()
    conn.increment_flow_control_window(15663105)
    sock.sendall(conn.data_to_send())
    sid = conn.get_next_available_stream_id()
    conn.send_headers(sid, [(":method", "GET"), (":authority", "localhost"),
                            (":scheme", "https"), (":path", "/json"),
                            ("user-agent", "h2-test"), ("priority", "u=0, i")],
                      end_stream=True, priority_weight=256,
                      priority_depends_on=0, priority_exclusive=True)
    sock.sendall(conn.data_to_send())
    body = b""
    done = False
    while not done:
        chunk = sock.recv(65536)
        assert chunk
        for event in conn.receive_data(chunk):
            if isinstance(event, h2.events.DataReceived):
                body += event.data
                conn.acknowledge_received_data(event.flow_controlled_length, sid)
            elif isinstance(event, h2.events.StreamEnded):
                done = True
        sock.sendall(conn.data_to_send())
    sock.close()
    data = json.loads(body)
    assert data["http"]["version"] == "h2"
    assert data["user_agent"] == "h2-test"
    assert data["http2"]["headers_priority"]["weight"] == 256
    assert data["http2"]["headers_priority"]["exclusive"] is True
    assert data["http2"]["window_update"] == 15663105
    assert data["akamai_text"].endswith("|15663105|0|m,a,s,p")
    assert data["ja4"][8:10] == "h2"


def test_ui_pages_not_recorded(server):
    port, store = server
    before = store.count()
    ctx = insecure()
    with urllib.request.urlopen(f"https://localhost:{port}/", context=ctx) as r:
        assert b"/fingerprint" in r.read()
    assert store.count() == before
    with urllib.request.urlopen(f"https://localhost:{port}/fingerprint", context=ctx) as r:
        assert b"Your fingerprint" in r.read()
    assert store.count() == before + 1
    ids = [row["id"] for row in store.list()[:2]]
    for path in ("/results", f"/results/{ids[0]}", f"/results/{ids[0]}.json",
                 f"/compare?a={ids[0]}&b={ids[1]}", "/api/results"):
        with urllib.request.urlopen(f"https://localhost:{port}{path}", context=ctx) as r:
            assert r.status == 200
    with urllib.request.urlopen(
            f"https://localhost:{port}/compare.json?a={ids[0]}&b={ids[1]}",
            context=ctx) as r:
        assert {s["title"] for s in json.load(r)["sections"]} >= {"TLS ClientHello", "HTTP/2"}
    assert store.count() == before + 1


def test_clear_results(server):
    """Runs last: it empties the module's shared store."""
    port, store = server
    conn = http.client.HTTPConnection("127.0.0.1", port)
    conn.request("GET", "/json")
    conn.getresponse().read()
    assert store.count() > 0
    conn.request("GET", "/results")
    assert b"Clear all results" in conn.getresponse().read()
    before = store.count()
    conn.request("GET", "/results/clear")
    resp = conn.getresponse()
    resp.read()
    assert resp.status == 405 and store.count() == before
    conn.request("POST", "/results/clear", body=b"",
                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    resp = conn.getresponse()
    resp.read()
    assert resp.status == 303 and resp.getheader("Location") == "/results"
    assert store.count() == 0
    conn.request("GET", "/json")
    assert json.loads(conn.getresponse().read())["id"] == 1
