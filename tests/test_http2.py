import hashlib
import struct

import hpack

from its_a_you_chrome.http2 import PREFACE, FrameRecorder, akamai_text


def frame(ftype, flags, stream, payload):
    return len(payload).to_bytes(3, "big") + bytes([ftype, flags]) + \
        struct.pack("!I", stream) + payload


def settings(*pairs):
    return frame(4, 0, 0, b"".join(struct.pack("!HI", k, v) for k, v in pairs))


def chrome_like_connection(encoder, headers, weight=256, exclusive=True):
    pri = struct.pack("!IB", (0x80000000 if exclusive else 0) | 0, weight - 1)
    return (PREFACE
            + settings((1, 65536), (2, 0), (4, 6291456), (6, 262144))
            + frame(8, 0, 0, struct.pack("!I", 15663105))
            + frame(1, 0x4 | 0x1 | 0x20, 1, pri + encoder.encode(headers)))


CHROME_HEADERS = [
    (":method", "GET"), (":authority", "localhost:8443"), (":scheme", "https"),
    (":path", "/json"), ("sec-ch-ua-mobile", "?0"), ("user-agent", "Mozilla/5.0"),
    ("accept", "*/*"), ("priority", "u=0, i"),
]


def test_chrome_like_fingerprint():
    rec = FrameRecorder()
    done = rec.feed(chrome_like_connection(hpack.Encoder(), CHROME_HEADERS))
    assert done == [1]
    snap = rec.snapshot(1)
    assert snap["akamai_text"] == "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
    assert snap["akamai_hash"] == hashlib.md5(snap["akamai_text"].encode()).hexdigest()
    # The real Chrome 158 / browserleaks value for this text:
    assert snap["akamai_hash"] == "52d84b11737d980aef856699f885ca86"
    assert snap["headers_priority"] == {"exclusive": True, "depends_on": 0,
                                        "weight": 256, "weight_raw": 255}
    assert snap["pseudo_header_order"] == [":method", ":authority", ":scheme", ":path"]
    assert [s["name"] for s in snap["settings"]] == [
        "HEADER_TABLE_SIZE", "ENABLE_PUSH", "INITIAL_WINDOW_SIZE", "MAX_HEADER_LIST_SIZE"]
    assert [f["type"] for f in snap["frames"]] == ["SETTINGS", "WINDOW_UPDATE", "HEADERS"]
    assert rec.streams[1]["headers"] == [list(h) for h in CHROME_HEADERS]


def test_urgency_weights_and_byte_by_byte_feeding():
    enc = hpack.Encoder()
    data = chrome_like_connection(enc, CHROME_HEADERS, weight=147, exclusive=True)
    pri = struct.pack("!IB", 0x80000000, 182)
    data += frame(1, 0x25, 3, pri + enc.encode(CHROME_HEADERS))
    rec = FrameRecorder()
    done = []
    for i in range(len(data)):  # frames split at every possible boundary
        done += rec.feed(data[i:i + 1])
    assert done == [1, 3]
    assert rec.snapshot(1)["headers_priority"]["weight"] == 147
    assert rec.snapshot(3)["headers_priority"]["weight"] == 183
    # HPACK dynamic table is shared across streams: second block decodes too
    assert rec.streams[3]["headers"] == rec.streams[1]["headers"]


def test_priority_frames_padding_and_continuation():
    enc = hpack.Encoder()
    block = enc.encode([(":method", "GET"), (":path", "/"), (":scheme", "https"),
                        (":authority", "x"), ("X-Mixed-Case", "kept")])
    data = PREFACE + settings((3, 100), (4, 10485760), (2, 0))
    data += frame(8, 0, 0, struct.pack("!I", 1048510465))
    # Firefox-style PRIORITY frames before any HEADERS
    data += frame(2, 0, 3, struct.pack("!IB", 0, 200))
    data += frame(2, 0, 5, struct.pack("!IB", 0x80000003, 100))
    # padded HEADERS without END_HEADERS, then CONTINUATION
    pad = 4
    data += frame(1, 0x8 | 0x1, 7, bytes([pad]) + block[:5] + b"\0" * pad)
    data += frame(9, 0x4, 7, block[5:])
    rec = FrameRecorder()
    assert rec.feed(data) == [7]
    snap = rec.snapshot(7)
    assert snap["akamai_text"] == ("3:100;4:10485760;2:0|1048510465|"
                                   "3:0:0:201,5:1:3:101|m,p,s,a")
    assert snap["headers_priority"] is None
    assert snap["continuation_frames"] == 1
    assert rec.streams[7]["headers"][-1] == ["X-Mixed-Case", "kept"]


def test_curl_akamai_from_browserleaks():
    text = akamai_text(
        [{"id": 3, "value": 100}, {"id": 4, "value": 10485760}, {"id": 2, "value": 0}],
        1048510465, [], [":method", ":scheme", ":authority", ":path"])
    assert text == "3:100;4:10485760;2:0|1048510465|0|m,s,a,p"
    assert hashlib.md5(text.encode()).hexdigest() == "64a832f547be33249bf4d33e8a46c5dc"


def test_no_window_update():
    assert akamai_text([{"id": 1, "value": 4096}], None, [], [":method"]) == "1:4096|00|0|m"


def test_settings_ack_and_ping_recorded():
    data = PREFACE + settings((1, 4096)) + frame(4, 1, 0, b"") + frame(6, 0, 0, b"\0" * 8)
    rec = FrameRecorder()
    rec.feed(data)
    assert [f["type"] for f in rec.frames] == ["SETTINGS", "SETTINGS", "PING"]
    assert rec.frames[1]["ack"] is True
    assert rec.settings == [{"id": 1, "name": "HEADER_TABLE_SIZE", "value": 4096}]
