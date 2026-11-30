"""Record raw HTTP/2 frames from a client, in the order they arrive.

:class:`FrameRecorder` is fed the same plaintext bytes that go to the ``h2``
protocol library, so it sees SETTINGS, WINDOW_UPDATE, PRIORITY and HEADERS
frames (with their priority fields and the HPACK-decoded header list) exactly
as the client sent them, before any library reorders or normalises them.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Any

import hpack

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

FRAME_TYPES = {
    0: "DATA", 1: "HEADERS", 2: "PRIORITY", 3: "RST_STREAM", 4: "SETTINGS",
    5: "PUSH_PROMISE", 6: "PING", 7: "GOAWAY", 8: "WINDOW_UPDATE",
    9: "CONTINUATION", 10: "ALTSVC", 12: "ORIGIN", 16: "PRIORITY_UPDATE",
}

SETTINGS_NAMES = {
    1: "HEADER_TABLE_SIZE", 2: "ENABLE_PUSH", 3: "MAX_CONCURRENT_STREAMS",
    4: "INITIAL_WINDOW_SIZE", 5: "MAX_FRAME_SIZE", 6: "MAX_HEADER_LIST_SIZE",
    8: "ENABLE_CONNECT_PROTOCOL", 9: "NO_RFC7540_PRIORITIES",
}

FLAG_END_STREAM = 0x1
FLAG_ACK = 0x1
FLAG_END_HEADERS = 0x4
FLAG_PADDED = 0x8
FLAG_PRIORITY = 0x20

PSEUDO_LETTERS = {":method": "m", ":authority": "a", ":scheme": "s",
                  ":path": "p", ":protocol": "r", ":status": "t"}

MAX_RECORDED_FRAMES = 200


class Http2ParseError(ValueError):
    pass


def _priority_fields(payload: bytes) -> dict[str, Any]:
    dep, wire_weight = struct.unpack("!IB", payload[:5])
    return {
        "exclusive": bool(dep >> 31),
        "depends_on": dep & 0x7FFFFFFF,
        "weight": wire_weight + 1,  # RFC 9113: wire value is weight - 1
        "weight_raw": wire_weight,
    }


class FrameRecorder:
    """Incrementally parse client-to-server HTTP/2 frames."""

    def __init__(self, expect_preface: bool = True) -> None:
        self._buf = bytearray()
        self._preface_pending = expect_preface
        self._decoder = hpack.Decoder()
        self._header_block: dict[int, bytearray] = {}
        self._header_frame: dict[int, dict[str, Any]] = {}
        self.frames: list[dict[str, Any]] = []
        self.settings: list[dict[str, Any]] | None = None
        self.window_update: int | None = None
        self.priority_frames: list[dict[str, Any]] = []
        #: PRIORITY frames seen before the first HEADERS frame (Akamai field).
        self.initial_priority_frames: list[dict[str, Any]] = []
        self.streams: dict[int, dict[str, Any]] = {}
        self.headers_seen = False
        self.total_frames = 0

    def feed(self, data: bytes) -> list[int]:
        """Consume bytes; return stream ids whose request headers completed."""
        self._buf += data
        completed: list[int] = []
        if self._preface_pending:
            if len(self._buf) < len(PREFACE):
                return completed
            if bytes(self._buf[:len(PREFACE)]) != PREFACE:
                raise Http2ParseError("missing HTTP/2 connection preface")
            del self._buf[:len(PREFACE)]
            self._preface_pending = False
        while len(self._buf) >= 9:
            length = int.from_bytes(self._buf[:3], "big")
            if len(self._buf) < 9 + length:
                break
            ftype = self._buf[3]
            flags = self._buf[4]
            stream_id = int.from_bytes(self._buf[5:9], "big") & 0x7FFFFFFF
            payload = bytes(self._buf[9:9 + length])
            del self._buf[:9 + length]
            done = self._frame(ftype, flags, stream_id, payload)
            if done is not None:
                completed.append(done)
        return completed

    # ------------------------------------------------------------------
    def _frame(self, ftype: int, flags: int, stream_id: int,
               payload: bytes) -> int | None:
        self.total_frames += 1
        info: dict[str, Any] = {
            "type": FRAME_TYPES.get(ftype, f"UNKNOWN({ftype})"),
            "type_id": ftype, "flags": flags, "stream_id": stream_id,
            "length": len(payload),
        }
        completed = None
        if ftype == 4:  # SETTINGS
            info["ack"] = bool(flags & FLAG_ACK)
            if not info["ack"]:
                values = []
                for i in range(0, len(payload) - len(payload) % 6, 6):
                    ident, value = struct.unpack("!HI", payload[i:i + 6])
                    values.append({"id": ident, "name": SETTINGS_NAMES.get(
                        ident, f"UNKNOWN_{ident}"), "value": value})
                info["settings"] = values
                if self.settings is None:
                    self.settings = values
        elif ftype == 8 and len(payload) >= 4:  # WINDOW_UPDATE
            inc = struct.unpack("!I", payload[:4])[0] & 0x7FFFFFFF
            info["increment"] = inc
            if stream_id == 0 and self.window_update is None:
                self.window_update = inc
        elif ftype == 2 and len(payload) >= 5:  # PRIORITY
            pri = _priority_fields(payload)
            info.update(pri)
            entry = {"stream_id": stream_id, **pri}
            self.priority_frames.append(entry)
            if not self.headers_seen:
                self.initial_priority_frames.append(entry)
        elif ftype == 1:  # HEADERS
            self.headers_seen = True
            body = payload
            pad = 0
            if flags & FLAG_PADDED:
                pad = body[0]
                body = body[1:]
            priority = None
            if flags & FLAG_PRIORITY:
                priority = _priority_fields(body)
                body = body[5:]
            if pad:
                body = body[:-pad]
            info["end_stream"] = bool(flags & FLAG_END_STREAM)
            info["end_headers"] = bool(flags & FLAG_END_HEADERS)
            info["priority"] = priority
            info["padded"] = bool(flags & FLAG_PADDED)
            self._header_frame[stream_id] = info
            self._header_block[stream_id] = bytearray(body)
            if flags & FLAG_END_HEADERS:
                completed = self._finish_headers(stream_id)
        elif ftype == 9:  # CONTINUATION
            info["end_headers"] = bool(flags & FLAG_END_HEADERS)
            if stream_id in self._header_block:
                self._header_block[stream_id] += payload
                self._header_frame[stream_id].setdefault(
                    "continuation_frames", 0)
                self._header_frame[stream_id]["continuation_frames"] += 1
                if flags & FLAG_END_HEADERS:
                    completed = self._finish_headers(stream_id)
        elif ftype == 3 and len(payload) >= 4:
            info["error_code"] = struct.unpack("!I", payload[:4])[0]
        elif ftype == 7 and len(payload) >= 8:
            last, code = struct.unpack("!II", payload[:8])
            info["last_stream_id"] = last & 0x7FFFFFFF
            info["error_code"] = code
        elif ftype == 0:
            info["end_stream"] = bool(flags & FLAG_END_STREAM)
        elif ftype == 16 and len(payload) >= 4:  # PRIORITY_UPDATE (RFC 9218)
            info["prioritized_stream_id"] = (
                struct.unpack("!I", payload[:4])[0] & 0x7FFFFFFF)
            info["field_value"] = payload[4:].decode("ascii", "replace")
        if len(self.frames) < MAX_RECORDED_FRAMES:
            self.frames.append(info)
        return completed

    def _finish_headers(self, stream_id: int) -> int:
        block = bytes(self._header_block.pop(stream_id))
        frame = self._header_frame.pop(stream_id)
        decoded = self._decoder.decode(block, raw=True)
        headers = [[n.decode("latin-1"), v.decode("latin-1")] for n, v in decoded]
        self.streams[stream_id] = {
            "stream_id": stream_id,
            "headers": headers,
            "priority": frame["priority"],
            "end_stream": frame["end_stream"],
            "continuation_frames": frame.get("continuation_frames", 0),
            "frame_index": self.total_frames,
        }
        return stream_id

    # ------------------------------------------------------------------
    def snapshot(self, stream_id: int) -> dict[str, Any]:
        """Everything recorded for the connection plus one request stream."""
        stream = self.streams.get(stream_id, {})
        headers = stream.get("headers", [])
        pseudo = [n for n, _ in headers if n.startswith(":")]
        text = akamai_text(self.settings or [], self.window_update,
                           self.initial_priority_frames, pseudo)
        return {
            "settings": self.settings or [],
            "window_update": self.window_update,
            "priority_frames": self.priority_frames,
            "stream_id": stream_id,
            "headers_priority": stream.get("priority"),
            "pseudo_header_order": pseudo,
            "continuation_frames": stream.get("continuation_frames", 0),
            "frames": self.frames[:stream.get("frame_index", len(self.frames))],
            "akamai_text": text,
            "akamai_hash": hashlib.md5(text.encode()).hexdigest(),
        }


def akamai_text(settings: list[dict[str, Any]], window_update: int | None,
                priority_frames: list[dict[str, Any]],
                pseudo_headers: list[str]) -> str:
    """Akamai HTTP/2 fingerprint: ``SETTINGS|WINDOW_UPDATE|PRIORITY|PSEUDO``.

    PRIORITY entries are ``stream:exclusive:depends_on:weight`` with the
    real weight (wire value + 1), or ``0`` if none were sent.
    """
    s = ";".join(f"{x['id']}:{x['value']}" for x in settings)
    w = str(window_update) if window_update is not None else "00"
    p = ",".join(f"{f['stream_id']}:{int(f['exclusive'])}:{f['depends_on']}:"
                 f"{f['weight']}" for f in priority_frames) or "0"
    h = ",".join(PSEUDO_LETTERS.get(n, n.lstrip(":")[:1]) for n in pseudo_headers)
    return f"{s}|{w}|{p}|{h}"
