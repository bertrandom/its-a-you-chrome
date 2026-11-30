import json
import struct
from pathlib import Path

import pytest

from its_a_you_chrome import tls

FIXTURES = Path(__file__).parent / "fixtures"


def load(name):
    data = json.loads((FIXTURES / f"{name}.json").read_text())
    return data, bytes.fromhex(data["client_hello_hex"])


# Values reported by https://tls.browserleaks.com/json for the same curl
# binary (curl 8.7.1, LibreSSL 3.3.6, macOS). curl's ClientHello is
# deterministic apart from random/session id/key share, so a ClientHello
# captured locally must give exactly these fingerprints.
BROWSERLEAKS_CURL = {
    "ja4": "t13d4907h2_0d8feac7bc37_7395dae3b2f3",
    "ja4_o": "t13d4907h2_2677ac475d6b_c6f9150fbe3b",
    "ja4_r": "t13d4907h2_0004,0005,000a,0016,002f,0033,0035,0039,003c,003d,0041,0045,0067,006b,0081,0084,0088,009c,009d,009e,009f,00ba,00be,00c0,00c4,00ff,1301,1302,1303,c007,c008,c009,c00a,c011,c012,c013,c014,c023,c024,c027,c028,c02b,c02c,c02f,c030,cca8,cca9,ccaa,ff85_000a,000b,000d,002b,0033_0806,0601,0603,0805,0501,0503,0804,0401,0403,0201,0203",
    "ja4_ro": "t13d4907h2_1303,1302,1301,cca9,cca8,ccaa,c030,c02c,c028,c024,c014,c00a,009f,006b,0039,ff85,00c4,0088,0081,009d,003d,0035,00c0,0084,c02f,c02b,c027,c023,c013,c009,009e,0067,0033,00be,0045,009c,003c,002f,00ba,0041,c011,c007,0005,0004,c012,c008,0016,000a,00ff_002b,0033,0000,000b,000a,000d,0010_0806,0601,0603,0805,0501,0503,0804,0401,0403,0201,0203",
    "ja3_hash": "375c6162a492dfbf2795909110ce8424",
    "ja3_text": "771,4867-4866-4865-52393-52392-52394-49200-49196-49192-49188-49172-49162-159-107-57-65413-196-136-129-157-61-53-192-132-49199-49195-49191-49187-49171-49161-158-103-51-190-69-156-60-47-186-65-49169-49159-5-4-49170-49160-22-10-255,43-51-0-11-10-13-16,29-23-24-25,0",
    "ja3n_hash": "90a369ebd76665d3296677774ee22ea2",
}


def test_curl_matches_browserleaks():
    _, raw = load("curl_8.7.1_macos")
    hello = tls.parse_client_hello(raw)
    for key, expected in BROWSERLEAKS_CURL.items():
        assert hello[key] == expected, key


def test_curl_fields():
    _, raw = load("curl_8.7.1_macos")
    h = tls.parse_client_hello(raw)
    assert h["record_version"] == 0x0301
    assert h["client_version"] == 0x0303
    assert h["server_name"] == "localhost"
    assert h["alpn"] == ["h2", "http/1.1"]
    assert [e["type"] for e in h["extensions"]] == [43, 51, 0, 11, 10, 13, 16]
    assert [v["value"] for v in h["supported_versions"]] == [0x0304, 0x0303, 0x0302, 0x0301]
    assert [g["name"] for g in h["supported_groups"]] == ["x25519", "secp256r1", "secp384r1", "secp521r1"]
    assert h["ec_point_formats"] == [{"value": 0, "name": "uncompressed"}]
    assert h["cipher_suites"][0] == {"value": 0x1303, "hex": "0x1303", "name": "TLS_CHACHA20_POLY1305_SHA256"}
    assert all(not v for v in h["grease"].values())
    assert h["session_id_length"] == 32


def test_chrome_hello():
    data, raw = load("chrome_158_headless")
    h = tls.parse_client_hello(raw)
    # Stable Chrome 158 fingerprints (extension order is randomised, so not JA3).
    assert h["ja4"] == "t13d1517h2_8daaf6152771_cb7bf5808d99"
    assert h["ja3n_hash"] == "bd4930bd9b000ee684830e44bab76fdf"
    for key in ("ja3_text", "ja3_hash", "ja4_o", "ja4_ro", "ja4_r"):
        assert h[key] == data[key]
    # GREASE is everywhere Chrome puts it, and kept in wire order.
    types = [e["type"] for e in h["extensions"]]
    assert tls.is_grease(types[0]) and tls.is_grease(types[-1])
    assert h["extensions"][-1]["name"] == "GREASE"
    assert tls.is_grease(h["cipher_suites"][0]["value"])
    assert h["grease"]["cipher_suites"] and h["grease"]["supported_groups"]
    assert h["grease"]["signature_algorithms"]  # Chrome 158 GREASEs sigalgs
    assert h["key_share"][1]["name"] == "X25519MLKEM768"
    assert h["key_share"][1]["length"] == 1216
    assert h["application_settings"] == ["h2"]
    assert h["compress_certificate"] == ["brotli"]
    assert h["psk_key_exchange_modes"] == [1]
    ech = next(e for e in h["extensions"] if e["type"] == 65037)
    assert ech["ech_type"] == 0 and ech["payload_length"] > 0
    # JA4 counts drop GREASE but keep SNI and ALPN.
    assert h["ja4"].startswith("t13d1517h2")


def test_foxio_reference_example():
    """The worked example from the FoxIO JA4 specification."""
    ciphers = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9,
               0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
    exts = [0x001B, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002D, 0x000D,
            0x0005, 0x0023, 0x0012, 0x002B, 0xFF01, 0x000B, 0x000A, 0x0015]
    sigs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
    out = tls.ja4([0x0A0A] + ciphers, [0x1A1A] + exts + [0x2A2A], sigs,
                  ["h2", "http/1.1"], [0x3A3A, 0x0304, 0x0303], 0x0303,
                  has_sni=True)
    assert out["ja4"] == "t13d1516h2_8daaf6152771_e5627efa2ab1"
    assert out["ja4_r"] == (
        "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,"
        "c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0015,0017,001b,0023,"
        "002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601")
    assert out["ja4_ro"].split("_")[2].startswith("001b,0000,0033,0010")


def test_ja4_edge_cases():
    out = tls.ja4([], [], [], [], [], 0x0303, has_sni=False)
    assert out["ja4"] == "t12i000000_000000000000_000000000000"
    assert tls._ja4_alpn(["http/1.1"]) == "h1"
    assert tls._ja4_alpn(["h"]) == "hh"
    assert tls._ja4_alpn(["\x00ab\xff"]) == "0f"  # non-alphanumeric -> hex
    # No signature algorithms: no trailing underscore before hashing.
    a = tls.ja4([0x1301], [0x000A], [], [], [], 0x0303, has_sni=False)
    assert a["ja4_r"].endswith("_1301_000a")


def test_ja3_removes_grease_and_sorts_for_ja3n():
    text = tls.ja3_text(771, [0x0A0A, 4865], [0x1A1A, 43, 0, 10], [0x2A2A, 29], [0])
    assert text == "771,4865,43-0-10,29,0"
    n = tls.ja3_text(771, [4865], [43, 0, 10], [29], [0], sort_extensions=True)
    assert n == "771,4865,0-10-43,29,0"


def _record(body, version=0x0301):
    return struct.pack("!BHH", 22, version, len(body)) + body


def test_hello_split_across_records():
    _, raw = load("chrome_158_headless")
    _, handshake = tls.split_records(raw)
    msg = b"\x01" + len(handshake).to_bytes(3, "big") + handshake
    parts = [msg[:100], msg[100:1000], msg[1000:]]
    fragmented = b"".join(_record(p) for p in parts)
    assert tls.parse_client_hello(fragmented)["ja4"] == tls.parse_client_hello(raw)["ja4"]
    # record_layer_needed reports missing bytes until the message is complete
    assert tls.record_layer_needed(fragmented[:3]) == 2
    assert tls.record_layer_needed(fragmented[:200]) > 0
    assert tls.record_layer_needed(fragmented) == 0


def test_rejects_non_tls():
    with pytest.raises(tls.ClientHelloError):
        tls.record_layer_needed(b"GET / HTTP/1.1\r\n")
    with pytest.raises(tls.ClientHelloError):
        tls.parse_client_hello(_record(b"\x01\x00\x00\x10" + b"\x03\x03"))


def test_trust_anchors_extension():
    _, raw = load("chrome_158_headless")
    h = tls.parse_client_hello(raw)
    ext = next(e for e in h["extensions"] if e["type"] == 0xCA34)
    assert ext["name"] == "trust_anchors"
    assert h["trust_anchors"][0] == "44947.2.1"
    assert h["trust_anchors"][-1] == "11129.9.15"
    assert tls.parse_client_hello(load("curl_8.7.1_macos")[1])["trust_anchors"] == []
    # list<2> of TrustAnchorID<1>; the last arc must not have its high bit set
    assert tls._parse_extension(0xCA34, bytes.fromhex("0004" "03820001")) == {
        "trust_anchors": ["256.1"]}
    assert tls._parse_extension(0xCA34, bytes.fromhex("0002" "0182"))["parse_error"]
