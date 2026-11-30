"""Field-by-field comparison of two recorded fingerprints.

Order-sensitive lists (cipher suites, extensions, headers, settings, ...) are
aligned with :class:`difflib.SequenceMatcher`, so an inserted or missing item
shows up as one line instead of shifting everything after it. GREASE values
are compared as the placeholder ``GREASE`` because clients pick them at
random for every connection.
"""

from __future__ import annotations

import difflib
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable

from .names import is_grease

MATCH = "match"
DIFFER = "differ"
REORDERED = "reordered"  # same items, different order


@dataclass
class Item:
    key: str            # what decides "same item" for alignment
    label: str          # what is shown
    value: Any = None   # compared after alignment (e.g. a header's value)


@dataclass
class ListLine:
    status: str  # same | value | only_a | only_b | changed | moved
    a: Item | None
    b: Item | None
    index_a: int | None
    index_b: int | None


@dataclass
class Row:
    label: str
    status: str
    a: Any = None
    b: Any = None
    lines: list[ListLine] = field(default_factory=list)
    note: str = ""

    @property
    def is_list(self) -> bool:
        return bool(self.lines) or isinstance(self.a, list)


@dataclass
class Section:
    title: str
    rows: list[Row]

    @property
    def status(self) -> str:
        if all(r.status == MATCH for r in self.rows):
            return MATCH
        return DIFFER


def _get(record: dict[str, Any] | None, path: str) -> Any:
    cur: Any = record
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def scalar_row(label: str, a: Any, b: Any) -> Row:
    return Row(label, MATCH if a == b else DIFFER, a, b)


def list_row(label: str, items_a: list[Item], items_b: list[Item]) -> Row:
    keys_a = [i.key for i in items_a]
    keys_b = [i.key for i in items_b]
    matcher = difflib.SequenceMatcher(None, keys_a, keys_b, autojunk=False)
    lines: list[ListLine] = []
    for op, a0, a1, b0, b1 in matcher.get_opcodes():
        if op == "equal":
            for i, j in zip(range(a0, a1), range(b0, b1)):
                ia, ib = items_a[i], items_b[j]
                status = "same" if ia.value == ib.value else "value"
                lines.append(ListLine(status, ia, ib, i, j))
        elif op == "replace":
            n = max(a1 - a0, b1 - b0)
            for k in range(n):
                i, j = a0 + k, b0 + k
                ia = items_a[i] if i < a1 else None
                ib = items_b[j] if j < b1 else None
                status = ("changed" if ia and ib else
                          "only_a" if ia else "only_b")
                lines.append(ListLine(status, ia, ib,
                                      i if ia else None, j if ib else None))
        elif op == "delete":
            for i in range(a0, a1):
                lines.append(ListLine("only_a", items_a[i], None, i, None))
        elif op == "insert":
            for j in range(b0, b1):
                lines.append(ListLine("only_b", None, items_b[j], None, j))

    note = ""
    if keys_a == keys_b and all(ln.status == "same" for ln in lines):
        status = MATCH
    elif Counter(keys_a) == Counter(keys_b):
        same_values = (sorted((i.key, repr(i.value)) for i in items_a)
                       == sorted((i.key, repr(i.value)) for i in items_b))
        if keys_a == keys_b:
            status, note = DIFFER, "same order, different values"
        elif same_values:
            status, note = REORDERED, "same items, different order"
            # Show position by position; an alignment would be mostly gaps.
            lines = [ListLine("same" if ia.key == ib.key else "moved",
                              ia, ib, i, i)
                     for i, (ia, ib) in enumerate(zip(items_a, items_b))]
        else:
            status, note = DIFFER, "different order and values"
    else:
        status = DIFFER
        only_a = len(Counter(keys_a) - Counter(keys_b))
        only_b = len(Counter(keys_b) - Counter(keys_a))
        note = f"{only_a} only in A, {only_b} only in B"
    return Row(label, status, [i.label for i in items_a],
               [i.label for i in items_b], lines, note)


# --------------------------------------------------------------------------
# Item builders
# --------------------------------------------------------------------------

def _grease_key(value: int) -> str:
    return "GREASE" if is_grease(value) else f"{value:#06x}"


def _coded(entries: list[dict[str, Any]] | None, key: str = "value") -> list[Item]:
    out = []
    for e in entries or []:
        v = e[key]
        label = f"GREASE ({v:#06x})" if is_grease(v) else f"{v:#06x} {e.get('name', '')}"
        out.append(Item(_grease_key(v), label.strip()))
    return out


def _extensions(record: dict[str, Any]) -> list[Item]:
    out = []
    for e in _get(record, "tls.extensions") or []:
        v = e["type"]
        if is_grease(v):
            out.append(Item("GREASE", f"GREASE ({v:#06x})"))
        else:
            out.append(Item(str(v), f"{v} {e['name']}"))
    return out


def _plain(values: list[Any] | None) -> list[Item]:
    return [Item(str(v), str(v)) for v in values or []]


def _headers(record: dict[str, Any]) -> list[Item]:
    return [Item(n, f"{n}: {v}", v) for n, v in _get(record, "http.headers") or []]


def _settings(record: dict[str, Any]) -> list[Item]:
    return [Item(s["name"], f"{s['name']} ({s['id']}) = {s['value']}", s["value"])
            for s in _get(record, "http2.settings") or []]


def _priority_frames(record: dict[str, Any]) -> list[Item]:
    out = []
    for f in _get(record, "http2.priority_frames") or []:
        text = (f"stream {f['stream_id']}: exclusive={int(f['exclusive'])} "
                f"depends_on={f['depends_on']} weight={f['weight']}")
        out.append(Item(text, text))
    return out


def _headers_priority(record: dict[str, Any], key: str) -> Any:
    pri = _get(record, "http2.headers_priority")
    return pri.get(key) if pri else None


def compare(a: dict[str, Any], b: dict[str, Any]) -> list[Section]:
    """Compare two records; returns sections of rows for display."""
    def scal(label: str, path: str | Callable[[dict[str, Any]], Any]) -> Row:
        get = path if callable(path) else (lambda r, p=path: _get(r, p))
        return scalar_row(label, get(a), get(b))

    def lst(label: str, build: Callable[[dict[str, Any]], list[Item]]) -> Row:
        return list_row(label, build(a), build(b))

    sections = [
        Section("Fingerprints", [
            scal("JA4", "ja4"),
            scal("JA4_r", "ja4_r"),
            scal("JA4_o", "ja4_o"),
            scal("JA3N hash", "ja3n_hash"),
            scal("JA3 hash", "ja3_hash"),
            scal("Akamai HTTP/2 hash", "akamai_hash"),
            scal("Akamai HTTP/2 text", "akamai_text"),
        ]),
        Section("TLS ClientHello", [
            scal("Record version", "tls.record_version"),
            scal("Client version", "tls.client_version_name"),
            scal("Session ID length", "tls.session_id_length"),
            scal("Server name (SNI)", "tls.server_name"),
            lst("Cipher suites", lambda r: _coded(_get(r, "tls.cipher_suites"))),
            lst("Extensions", _extensions),
            lst("Supported groups", lambda r: _coded(_get(r, "tls.supported_groups"))),
            lst("Key share groups", lambda r: _coded(_get(r, "tls.key_share"), "group")),
            lst("EC point formats", lambda r: _plain(
                [f["name"] for f in _get(r, "tls.ec_point_formats") or []])),
            lst("Signature algorithms",
                lambda r: _coded(_get(r, "tls.signature_algorithms"))),
            lst("Supported versions",
                lambda r: _coded(_get(r, "tls.supported_versions"))),
            lst("ALPN", lambda r: _plain(_get(r, "tls.alpn"))),
            lst("ALPS (application_settings)",
                lambda r: _plain(_get(r, "tls.application_settings"))),
            lst("Certificate compression",
                lambda r: _plain(_get(r, "tls.compress_certificate"))),
            lst("Trust anchors", lambda r: _plain(_get(r, "tls.trust_anchors"))),
            lst("PSK key exchange modes",
                lambda r: _plain(_get(r, "tls.psk_key_exchange_modes"))),
            lst("Compression methods",
                lambda r: _plain(_get(r, "tls.compression_methods"))),
            scal("Negotiated version", "tls.negotiated.version"),
            scal("Negotiated cipher", "tls.negotiated.cipher"),
            scal("Negotiated ALPN", "tls.negotiated.alpn"),
        ]),
        Section("HTTP/2", [
            lst("SETTINGS", _settings),
            scal("WINDOW_UPDATE increment", "http2.window_update"),
            lst("PRIORITY frames", _priority_frames),
            scal("HEADERS weight", lambda r: _headers_priority(r, "weight")),
            scal("HEADERS exclusive", lambda r: _headers_priority(r, "exclusive")),
            scal("HEADERS depends on", lambda r: _headers_priority(r, "depends_on")),
            lst("Pseudo-header order",
                lambda r: _plain(_get(r, "http2.pseudo_header_order"))),
        ]),
        Section("HTTP request", [
            scal("HTTP version", "http.version"),
            scal("Method", "http.method"),
            scal("Path", "http.path"),
            scal("User-Agent", "user_agent"),
            lst("Headers (order, case and value)", _headers),
        ]),
    ]
    return sections
