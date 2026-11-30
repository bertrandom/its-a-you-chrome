"""The fingerprinting server.

Each TCP connection is handled like this:

1. Read the first bytes. A TLS handshake record (0x16) means TLS; anything
   else is plaintext HTTP/1.1 or HTTP/2 with prior knowledge.
2. For TLS, read whole records until the ClientHello is complete, keep the raw
   bytes, then hand them to an :class:`ssl.SSLObject` through a
   :class:`ssl.MemoryBIO` and finish the handshake.
3. Depending on ALPN, speak HTTP/2 (frames are recorded by
   :class:`~its_a_you_chrome.http2.FrameRecorder` before the ``h2`` library
   sees them) or HTTP/1.1 (parsed by hand to keep header case and order).
"""

from __future__ import annotations

import asyncio
import datetime as dt
import itertools
import logging
import ssl
from dataclasses import dataclass, field
from typing import Any

import h2.config
import h2.connection
import h2.events
import h2.exceptions

from . import tls
from .http2 import PREFACE, FrameRecorder

log = logging.getLogger("its_a_you_chrome")

READ_TIMEOUT = 120
MAX_HEAD = 256 * 1024
MAX_BODY = 16 * 1024 * 1024
SERVER_NAME = "its-a-you-chrome"

_conn_ids = itertools.count(1)


@dataclass
class ConnInfo:
    id: int
    client_ip: str
    client_port: int
    tls: dict[str, Any] | None = None
    requests: int = 0


@dataclass
class Request:
    conn: ConnInfo
    http_version: str
    method: str
    path: str
    headers: list[list[str]]
    body: bytes = b""
    http2: dict[str, Any] | None = None

    def header(self, name: str) -> str | None:
        name = name.lower()
        for n, v in self.headers:
            if n.lower() == name:
                return v
        return None

    @property
    def query(self) -> dict[str, str]:
        from urllib.parse import parse_qsl, urlsplit
        return dict(parse_qsl(urlsplit(self.path).query))

    @property
    def route(self) -> str:
        return self.path.split("?", 1)[0]


@dataclass
class Response:
    status: int = 200
    body: bytes = b""
    content_type: str = "text/html; charset=utf-8"
    headers: list[tuple[str, str]] = field(default_factory=list)


REASONS = {200: "OK", 204: "No Content", 303: "See Other", 400: "Bad Request",
           404: "Not Found", 405: "Method Not Allowed",
           413: "Payload Too Large", 431: "Request Header Fields Too Large",
           500: "Internal Server Error"}


def build_record(req: Request) -> dict[str, Any]:
    """The fingerprint record for one request (not yet stored)."""
    hello = req.conn.tls
    h2 = req.http2
    record: dict[str, Any] = {
        "id": None,
        "time": dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds"),
        "client_ip": req.conn.client_ip,
        "client_port": req.conn.client_port,
        "connection_id": req.conn.id,
        "request_on_connection": req.conn.requests,
        "user_agent": req.header("user-agent"),
    }
    for key in ("ja4", "ja4_r", "ja4_o", "ja4_ro", "ja3_hash", "ja3_text",
                "ja3n_hash", "ja3n_text"):
        record[key] = hello.get(key) if hello else None
    record["akamai_hash"] = h2["akamai_hash"] if h2 else None
    record["akamai_text"] = h2["akamai_text"] if h2 else None
    record["tls"] = hello
    record["http2"] = h2
    record["http"] = {
        "version": req.http_version,
        "method": req.method,
        "path": req.path,
        "headers": req.headers,
        "header_order": [n for n, _ in req.headers],
        "body_length": len(req.body),
    }
    return record


# --------------------------------------------------------------------------
# Byte transports
# --------------------------------------------------------------------------

class PlainIO:
    def __init__(self, reader: asyncio.StreamReader,
                 writer: asyncio.StreamWriter, initial: bytes = b"") -> None:
        self.reader, self.writer = reader, writer
        self._initial = initial

    async def recv(self) -> bytes:
        if self._initial:
            data, self._initial = self._initial, b""
            return data
        return await asyncio.wait_for(self.reader.read(65536), READ_TIMEOUT)

    def send(self, data: bytes) -> None:
        if data:
            self.writer.write(data)

    async def drain(self) -> None:
        await self.writer.drain()

    def close(self) -> None:
        self.writer.close()


class TLSIO(PlainIO):
    """TLS over a raw stream through MemoryBIO, so we saw the ClientHello."""

    def __init__(self, reader: asyncio.StreamReader,
                 writer: asyncio.StreamWriter, context: ssl.SSLContext,
                 client_hello: bytes) -> None:
        super().__init__(reader, writer)
        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        self.obj = context.wrap_bio(self.incoming, self.outgoing,
                                    server_side=True)
        self.incoming.write(client_hello)

    def _flush(self) -> None:
        data = self.outgoing.read()
        if data:
            self.writer.write(data)

    async def _fill(self) -> bool:
        data = await asyncio.wait_for(self.reader.read(65536), READ_TIMEOUT)
        if not data:
            self.incoming.write_eof()
            return False
        self.incoming.write(data)
        return True

    async def handshake(self) -> None:
        while True:
            try:
                self.obj.do_handshake()
                self._flush()
                await self.writer.drain()
                return
            except ssl.SSLWantReadError:
                self._flush()
                await self.writer.drain()
                if not await self._fill():
                    raise ConnectionError("EOF during TLS handshake")
            except ssl.SSLError:
                self._flush()  # send the alert
                raise

    async def recv(self) -> bytes:
        while True:
            try:
                data = self.obj.read(65536)
                self._flush()
                return data
            except ssl.SSLWantReadError:
                self._flush()
                if not await self._fill():
                    try:
                        return self.obj.read(65536)
                    except ssl.SSLError:
                        return b""
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                return b""

    def send(self, data: bytes) -> None:
        if data:
            self.obj.write(data)
            self._flush()

    def negotiated(self) -> dict[str, Any]:
        cipher = self.obj.cipher()
        return {"version": self.obj.version(),
                "cipher": cipher[0] if cipher else None,
                "alpn": self.obj.selected_alpn_protocol()}


# --------------------------------------------------------------------------
# Server
# --------------------------------------------------------------------------

class FingerprintServer:
    def __init__(self, app: Any, ssl_context: ssl.SSLContext) -> None:
        self.app = app
        self.ssl_context = ssl_context

    async def handle(self, reader: asyncio.StreamReader,
                     writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("?", 0)
        ip = peer[0]
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        conn = ConnInfo(next(_conn_ids), ip, peer[1])
        try:
            await self._serve(conn, reader, writer)
        except (ConnectionError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            pass
        except ssl.SSLError as exc:
            log.info("conn %d from %s: TLS error: %s", conn.id, ip, exc)
        except Exception:
            log.exception("conn %d from %s: unexpected error", conn.id, ip)
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _serve(self, conn: ConnInfo, reader: asyncio.StreamReader,
                     writer: asyncio.StreamWriter) -> None:
        first = await asyncio.wait_for(reader.read(65536), READ_TIMEOUT)
        if not first:
            return
        if first[0] == 0x16:
            buf = first
            while (need := tls.record_layer_needed(buf)) > 0:
                more = await asyncio.wait_for(reader.read(max(need, 4096)),
                                              READ_TIMEOUT)
                if not more:
                    return
                buf += more
            hello = tls.parse_client_hello(buf)
            io: PlainIO = TLSIO(reader, writer, self.ssl_context, buf)
            await io.handshake()
            hello["negotiated"] = io.negotiated()
            conn.tls = hello
            alpn = hello["negotiated"]["alpn"]
            log.info("conn %d from %s: %s %s alpn=%s ja4=%s", conn.id,
                     conn.client_ip, hello["negotiated"]["version"],
                     hello["negotiated"]["cipher"], alpn, hello["ja4"])
            if alpn == "h2":
                await self._serve_h2(conn, io, b"")
            else:
                await self._serve_h1(conn, io, b"")
        else:
            io = PlainIO(reader, writer)
            if PREFACE.startswith(first[:len(PREFACE)]) and first[:3] == b"PRI":
                await self._serve_h2(conn, io, first)
            else:
                await self._serve_h1(conn, io, first)

    # ---------------------------------------------------------------- app
    def _dispatch(self, req: Request) -> Response:
        req.conn.requests += 1
        try:
            return self.app.handle(req)
        except Exception:
            log.exception("error handling %s %s", req.method, req.path)
            return Response(500, b"internal error\n", "text/plain")

    # ----------------------------------------------------------- HTTP/1.1
    async def _serve_h1(self, conn: ConnInfo, io: PlainIO, buf: bytes) -> None:
        data = bytearray(buf)
        while True:
            while b"\r\n\r\n" not in data:
                if len(data) > MAX_HEAD:
                    await self._h1_send(io, Response(431, b"", "text/plain"),
                                        "HEAD", True)
                    return
                chunk = await io.recv()
                if not chunk:
                    return
                data += chunk
            head, _, rest = bytes(data).partition(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            try:
                method, target, version = lines[0].split(" ", 2)
            except ValueError:
                await self._h1_send(io, Response(400, b"bad request line\n",
                                                 "text/plain"), "GET", True)
                return
            headers: list[list[str]] = []
            for line in lines[1:]:
                if not line:
                    continue
                if line[0] in " \t" and headers:  # obsolete line folding
                    headers[-1][1] += " " + line.strip()
                    continue
                name, _, value = line.partition(":")
                headers.append([name, value.strip(" \t")])
            req = Request(conn, version, method, target, headers)

            data = bytearray(rest)
            te = (req.header("transfer-encoding") or "").lower()
            if "chunked" in te:
                body, data = await self._read_chunked(io, data)
                if body is None:
                    return
            else:
                length = int(req.header("content-length") or 0)
                if length > MAX_BODY:
                    await self._h1_send(io, Response(413, b"", "text/plain"),
                                        method, True)
                    return
                while len(data) < length:
                    chunk = await io.recv()
                    if not chunk:
                        return
                    data += chunk
                body, data = bytes(data[:length]), data[length:]
            req.body = body

            resp = self._dispatch(req)
            conn_hdr = (req.header("connection") or "").lower()
            close = ("close" in conn_hdr
                     or (version == "HTTP/1.0" and "keep-alive" not in conn_hdr))
            await self._h1_send(io, resp, method, close)
            if close:
                return

    async def _read_chunked(self, io: PlainIO,
                            data: bytearray) -> tuple[bytes | None, bytearray]:
        body = bytearray()
        while True:
            while b"\r\n" not in data:
                chunk = await io.recv()
                if not chunk:
                    return None, data
                data += chunk
            line, _, rest = bytes(data).partition(b"\r\n")
            size = int(line.split(b";")[0].strip() or b"0", 16)
            data = bytearray(rest)
            if size == 0:
                while b"\r\n" not in data:  # trailers end with an empty line
                    chunk = await io.recv()
                    if not chunk:
                        return bytes(body), data
                    data += chunk
                while not data.startswith(b"\r\n"):
                    _, _, rest = bytes(data).partition(b"\r\n")
                    data = bytearray(rest)
                    while b"\r\n" not in data:
                        chunk = await io.recv()
                        if not chunk:
                            return bytes(body), data
                        data += chunk
                return bytes(body), data[2:]
            while len(data) < size + 2:
                chunk = await io.recv()
                if not chunk:
                    return None, data
                data += chunk
            body += data[:size]
            data = data[size + 2:]
            if len(body) > MAX_BODY:
                return None, data

    async def _h1_send(self, io: PlainIO, resp: Response, method: str,
                       close: bool) -> None:
        lines = [f"HTTP/1.1 {resp.status} {REASONS.get(resp.status, 'OK')}",
                 f"Server: {SERVER_NAME}",
                 f"Content-Type: {resp.content_type}",
                 f"Content-Length: {len(resp.body)}",
                 "Cache-Control: no-store"]
        lines += [f"{k}: {v}" for k, v in resp.headers]
        lines.append("Connection: close" if close else "Connection: keep-alive")
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        io.send(head + (b"" if method == "HEAD" else resp.body))
        await io.drain()

    # ------------------------------------------------------------- HTTP/2
    async def _serve_h2(self, conn: ConnInfo, io: PlainIO, initial: bytes) -> None:
        config = h2.config.H2Configuration(
            client_side=False, header_encoding=None,
            validate_inbound_headers=False, normalize_inbound_headers=False)
        h2c = h2.connection.H2Connection(config=config)
        h2c.initiate_connection()
        io.send(h2c.data_to_send())
        await io.drain()

        recorder = FrameRecorder()
        bodies: dict[int, bytearray] = {}
        window_open = asyncio.Event()
        tasks: set[asyncio.Task[None]] = set()

        async def respond(stream_id: int) -> None:
            stream = recorder.streams.get(stream_id)
            if stream is None:
                return
            headers = stream["headers"]
            pseudo = {n: v for n, v in headers if n.startswith(":")}
            req = Request(conn, "h2", pseudo.get(":method", "GET"),
                          pseudo.get(":path", "/"),
                          [list(h) for h in headers],
                          bytes(bodies.pop(stream_id, b"")),
                          recorder.snapshot(stream_id))
            resp = self._dispatch(req)
            out_headers = [(":status", str(resp.status)),
                           ("server", SERVER_NAME),
                           ("content-type", resp.content_type),
                           ("content-length", str(len(resp.body))),
                           ("cache-control", "no-store")]
            out_headers += [(k.lower(), v) for k, v in resp.headers]
            try:
                body = b"" if req.method == "HEAD" else resp.body
                h2c.send_headers(stream_id, out_headers, end_stream=not body)
                io.send(h2c.data_to_send())
                view = memoryview(body)
                while view:
                    window = min(h2c.local_flow_control_window(stream_id),
                                 h2c.max_outbound_frame_size)
                    if window <= 0:
                        window_open.clear()
                        await window_open.wait()
                        continue
                    chunk, view = view[:window], view[window:]
                    h2c.send_data(stream_id, bytes(chunk), end_stream=not view)
                    io.send(h2c.data_to_send())
                    await io.drain()
                await io.drain()
            except (h2.exceptions.StreamClosedError, h2.exceptions.ProtocolError):
                pass

        try:
            data = initial
            while True:
                if not data:
                    data = await io.recv()
                    if not data:
                        break
                try:
                    recorder.feed(data)
                except Exception as exc:  # keep serving; the record says so
                    log.warning("conn %d: frame recorder failed: %s", conn.id, exc)
                try:
                    events = h2c.receive_data(data)
                except h2.exceptions.ProtocolError as exc:
                    log.info("conn %d: HTTP/2 protocol error: %s", conn.id, exc)
                    io.send(h2c.data_to_send())
                    await io.drain()
                    break
                data = b""
                terminated = False
                for event in events:
                    if isinstance(event, h2.events.RequestReceived):
                        bodies[event.stream_id] = bytearray()
                    elif isinstance(event, h2.events.DataReceived):
                        buf = bodies.setdefault(event.stream_id, bytearray())
                        if len(buf) < MAX_BODY:
                            buf += event.data
                        h2c.acknowledge_received_data(
                            event.flow_controlled_length, event.stream_id)
                    elif isinstance(event, h2.events.StreamEnded):
                        task = asyncio.ensure_future(respond(event.stream_id))
                        tasks.add(task)
                        task.add_done_callback(tasks.discard)
                    elif isinstance(event, (h2.events.WindowUpdated,
                                            h2.events.RemoteSettingsChanged)):
                        window_open.set()
                    elif isinstance(event, h2.events.StreamReset):
                        bodies.pop(event.stream_id, None)
                        window_open.set()
                    elif isinstance(event, h2.events.ConnectionTerminated):
                        terminated = True
                io.send(h2c.data_to_send())
                await io.drain()
                if terminated:
                    break
            if tasks:
                await asyncio.wait(tasks, timeout=5)
        finally:
            for task in tasks:
                task.cancel()
