import copy
import json
from pathlib import Path

from its_a_you_chrome import tls
from its_a_you_chrome.compare import DIFFER, MATCH, REORDERED, Item, compare, list_row

FIXTURES = Path(__file__).parent / "fixtures"


def items(*keys):
    return [Item(k, k) for k in keys]


def test_list_row_statuses():
    assert list_row("x", items("a", "b"), items("a", "b")).status == MATCH
    row = list_row("x", items("a", "b", "c"), items("c", "a", "b"))
    assert row.status == REORDERED
    assert [ln.status for ln in row.lines] == ["moved", "moved", "moved"]
    row = list_row("x", items("a", "b", "c"), items("a", "c"))
    assert row.status == DIFFER
    assert [ln.status for ln in row.lines] == ["same", "only_a", "same"]
    assert row.note == "1 only in A, 0 only in B"
    row = list_row("x", items("a"), items("a", "z"))
    assert [ln.status for ln in row.lines] == ["same", "only_b"]


def test_list_row_values():
    a = [Item("accept", "accept: */*", "*/*"), Item("ua", "ua: x", "x")]
    b = [Item("accept", "accept: */*", "*/*"), Item("ua", "ua: y", "y")]
    row = list_row("headers", a, b)
    assert row.status == DIFFER and row.note == "same order, different values"
    assert [ln.status for ln in row.lines] == ["same", "value"]


def _record(name):
    data = json.loads((FIXTURES / f"{name}.json").read_text())
    hello = tls.parse_client_hello(bytes.fromhex(data["client_hello_hex"]))
    return {
        "id": 1, "user_agent": data["user_agent"], **{k: hello[k] for k in (
            "ja4", "ja4_r", "ja4_o", "ja3_hash", "ja3n_hash")},
        "akamai_hash": data["akamai_hash"], "akamai_text": data["akamai_text"],
        "tls": hello,
        "http2": {"settings": [{"id": 1, "name": "HEADER_TABLE_SIZE", "value": 65536}],
                  "window_update": 15663105, "priority_frames": [],
                  "headers_priority": {"weight": 256, "exclusive": True, "depends_on": 0},
                  "pseudo_header_order": [":method", ":authority", ":scheme", ":path"]},
        "http": {"version": "h2", "method": "GET", "path": "/json",
                 "headers": [[":method", "GET"], ["user-agent", data["user_agent"]]]},
    }


def rows(sections):
    return {r.label: r for s in sections for r in s.rows}


def test_identical_records_match():
    rec = _record("chrome_158_headless")
    assert all(s.status == MATCH for s in compare(rec, copy.deepcopy(rec)))


def test_chrome_vs_its_a_me_chrome():
    chrome = _record("chrome_158_headless")
    clone = _record("its_a_me_chrome_document")
    r = rows(compare(chrome, clone))
    assert r["JA4"].status == MATCH
    assert r["JA3N hash"].status == MATCH
    # GREASE values differ per connection but compare as equal
    assert r["Cipher suites"].status == MATCH
    assert r["Supported groups"].status == MATCH
    # Chrome permutes extensions: same set, different order
    assert r["Extensions"].status == REORDERED
    assert r["JA3 hash"].status == DIFFER
    # Chrome 158 sends a GREASE signature algorithm, chrome152 does not
    assert r["Signature algorithms"].status == DIFFER
    assert r["User-Agent"].status == DIFFER


def test_header_and_settings_differences():
    a = _record("chrome_158_headless")
    b = copy.deepcopy(a)
    b["http"]["headers"] = [["user-agent", a["user_agent"]], [":method", "GET"]]
    b["http2"]["settings"][0]["value"] = 4096
    b["http2"]["headers_priority"]["weight"] = 147
    r = rows(compare(a, b))
    assert r["Headers (order, case and value)"].status == REORDERED
    assert r["SETTINGS"].status == DIFFER
    assert r["HEADERS weight"].status == DIFFER
    b["http"]["headers"] = [[":method", "GET"], ["User-Agent", a["user_agent"]]]
    assert rows(compare(a, b))["Headers (order, case and value)"].status == DIFFER


def test_http1_record_without_http2_or_tls():
    a = _record("chrome_158_headless")
    b = copy.deepcopy(a)
    b["http2"] = None
    b["tls"] = None
    r = rows(compare(a, b))
    assert r["SETTINGS"].status == DIFFER
    assert r["Cipher suites"].status == DIFFER


def test_trust_anchors_decoded_and_order_checked():
    chrome = _record("chrome_158_headless")
    clone = _record("its_a_me_chrome_document")
    ids = chrome["tls"]["trust_anchors"]
    assert len(ids) == 28
    assert ids[:2] == ["44947.2.1", "44947.2.6"]
    assert "52580.200109.1.7" in ids and "11129.9.1" in ids
    r = rows(compare(chrome, clone))
    # its-a-me-chrome sends the same IDs as Chrome 158, but shuffled
    assert sorted(clone["tls"]["trust_anchors"]) == sorted(ids)
    assert r["Trust anchors"].status == REORDERED
    assert rows(compare(chrome, copy.deepcopy(chrome)))["Trust anchors"].status == MATCH
    # records saved before trust anchors were decoded have no such key
    old = copy.deepcopy(chrome)
    del old["tls"]["trust_anchors"]
    assert rows(compare(old, chrome))["Trust anchors"].status == DIFFER
