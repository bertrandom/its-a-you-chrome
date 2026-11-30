"""Parse a raw TLS ClientHello and compute JA3, JA3N and JA4 fingerprints.

The input is the raw bytes read off the socket before they are handed to
:mod:`ssl`: one or more TLS records carrying a handshake ClientHello.
Everything is kept in the order it was sent, GREASE values included.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Any

from . import names
from .names import is_grease


class ClientHelloError(ValueError):
    """The bytes are not a (complete) TLS ClientHello."""


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def take(self, n: int) -> bytes:
        if n > self.remaining():
            raise ClientHelloError("truncated ClientHello")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("!H", self.take(2))[0]

    def u24(self) -> int:
        b = self.take(3)
        return (b[0] << 16) | (b[1] << 8) | b[2]

    def vec(self, length_bytes: int) -> bytes:
        n = {1: self.u8, 2: self.u16, 3: self.u24}[length_bytes]()
        return self.take(n)


def _u16_list(data: bytes) -> list[int]:
    if len(data) % 2:
        raise ClientHelloError("odd-length u16 list")
    return [v for (v,) in struct.iter_unpack("!H", data)]


# --------------------------------------------------------------------------
# Record layer
# --------------------------------------------------------------------------

def record_layer_needed(buf: bytes) -> int:
    """How many more bytes are needed before the ClientHello is complete.

    Returns 0 once ``buf`` holds the whole handshake message. Raises
    :class:`ClientHelloError` if ``buf`` is not TLS handshake records.
    """
    handshake = bytearray()
    pos = 0
    while True:
        if len(buf) - pos < 5:
            return 5 - (len(buf) - pos)
        ctype, _version, length = struct.unpack("!BHH", buf[pos:pos + 5])
        if ctype != 22:
            raise ClientHelloError(f"not a handshake record (type {ctype})")
        if len(buf) - pos - 5 < length:
            return length - (len(buf) - pos - 5)
        handshake += buf[pos + 5:pos + 5 + length]
        pos += 5 + length
        if len(handshake) >= 4:
            if handshake[0] != 1:
                raise ClientHelloError("first handshake message is not ClientHello")
            msg_len = int.from_bytes(handshake[1:4], "big")
            if len(handshake) >= 4 + msg_len:
                return 0


def split_records(buf: bytes) -> tuple[int, bytes]:
    """Return (record-layer version, reassembled ClientHello handshake body)."""
    handshake = bytearray()
    pos = 0
    record_version = None
    while pos + 5 <= len(buf):
        ctype, version, length = struct.unpack("!BHH", buf[pos:pos + 5])
        if ctype != 22:
            break
        if record_version is None:
            record_version = version
        handshake += buf[pos + 5:pos + 5 + length]
        pos += 5 + length
    if record_version is None or len(handshake) < 4 or handshake[0] != 1:
        raise ClientHelloError("no ClientHello in buffer")
    msg_len = int.from_bytes(handshake[1:4], "big")
    if len(handshake) < 4 + msg_len:
        raise ClientHelloError("truncated ClientHello")
    return record_version, bytes(handshake[4:4 + msg_len])


# --------------------------------------------------------------------------
# ClientHello
# --------------------------------------------------------------------------

def _parse_extension(ext_type: int, data: bytes) -> dict[str, Any]:
    """Decode the body of the extensions we know; others keep raw hex."""
    r = _Reader(data)
    out: dict[str, Any] = {}
    try:
        if ext_type == 0 and data:  # server_name
            entries = _Reader(r.vec(2))
            hosts = []
            while entries.remaining():
                kind = entries.u8()
                host = entries.vec(2)
                if kind == 0:
                    hosts.append(host.decode("ascii", "replace"))
            out["server_name"] = hosts[0] if hosts else None
        elif ext_type == 10:
            out["groups"] = _u16_list(r.vec(2))
        elif ext_type == 11:
            out["formats"] = list(r.vec(1))
        elif ext_type in (13, 50):
            out["algorithms"] = _u16_list(r.vec(2))
        elif ext_type == 16:
            out["protocols"] = _parse_protocol_list(r.vec(2))
        elif ext_type in (17513, 17613):  # ALPS
            out["protocols"] = _parse_protocol_list(r.vec(2))
        elif ext_type == 43:
            out["versions"] = _u16_list(r.vec(1))
        elif ext_type == 45:
            out["modes"] = list(r.vec(1))
        elif ext_type == 27:
            out["algorithms"] = _u16_list(r.vec(1))
        elif ext_type == 28:
            out["limit"] = r.u16()
        elif ext_type == 51:
            shares = _Reader(r.vec(2))
            out["shares"] = []
            while shares.remaining():
                group = shares.u16()
                key = shares.vec(2)
                out["shares"].append({"group": group, "length": len(key)})
        elif ext_type == 5 and data:
            out["status_type"] = r.u8()
        elif ext_type == 21:
            out["padding_length"] = len(data)
        elif ext_type == 65281:
            out["renegotiated_connection"] = r.vec(1).hex()
        elif ext_type == 0xCA34:  # trust_anchors: TrustAnchorID<1..2^8-1> list<2>
            ids = _Reader(r.vec(2))
            out["trust_anchors"] = []
            while ids.remaining():
                out["trust_anchors"].append(_relative_oid(ids.vec(1)))
        elif ext_type == 65037 and data:
            # ECH outer: type(1) kdf(2) aead(2) config_id(1) enc<2> payload<2>
            out["ech_type"] = r.u8()
            if out["ech_type"] == 0:
                out["kdf_id"] = r.u16()
                out["aead_id"] = r.u16()
                out["config_id"] = r.u8()
                out["enc_length"] = len(r.vec(2))
                out["payload_length"] = len(r.vec(2))
    except ClientHelloError:
        out["parse_error"] = True
    return out


def _relative_oid(data: bytes) -> str:
    """Dotted form of a BER relative OID (base-128 arcs), e.g. ``44947.2.1``."""
    arcs, cur = [], 0
    for b in data:
        cur = (cur << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(cur)
            cur = 0
    if data and data[-1] & 0x80:
        raise ClientHelloError("truncated trust anchor ID")
    return ".".join(map(str, arcs))


def _parse_protocol_list(data: bytes) -> list[str]:
    r = _Reader(data)
    protocols = []
    while r.remaining():
        protocols.append(r.vec(1).decode("ascii", "replace"))
    return protocols


def parse_client_hello(raw: bytes) -> dict[str, Any]:
    """Parse raw TLS record bytes holding a ClientHello.

    Returns a JSON-serialisable dict. List fields keep the wire order and
    include GREASE values (see the ``grease`` key for a summary).
    """
    record_version, body = split_records(raw)
    r = _Reader(body)
    client_version = r.u16()
    random = r.take(32)
    session_id = r.vec(1)
    ciphers = _u16_list(r.vec(2))
    compression = list(r.vec(1))
    extensions: list[dict[str, Any]] = []
    if r.remaining():
        ext_r = _Reader(r.vec(2))
        while ext_r.remaining():
            ext_type = ext_r.u16()
            ext_data = ext_r.vec(2)
            ext = {
                "type": ext_type,
                "name": names.name(names.EXTENSIONS, ext_type),
                "length": len(ext_data),
                "data": ext_data.hex(),
            }
            ext.update(_parse_extension(ext_type, ext_data))
            extensions.append(ext)

    def ext_field(ext_type: int, key: str, default: Any = None) -> Any:
        for e in extensions:
            if e["type"] == ext_type:
                return e.get(key, default)
        return default

    groups = ext_field(10, "groups", [])
    point_formats = ext_field(11, "formats", [])
    sig_algs = ext_field(13, "algorithms", [])
    alpn = ext_field(16, "protocols", [])
    versions = ext_field(43, "versions", [])
    key_shares = ext_field(51, "shares", [])

    ext_types = [e["type"] for e in extensions]
    grease = {
        "cipher_suites": [c for c in ciphers if is_grease(c)],
        "extensions": [e for e in ext_types if is_grease(e)],
        "supported_groups": [g for g in groups if is_grease(g)],
        "supported_versions": [v for v in versions if is_grease(v)],
        "signature_algorithms": [s for s in sig_algs if is_grease(s)],
        "key_share": [k["group"] for k in key_shares if is_grease(k["group"])],
    }

    hello: dict[str, Any] = {
        "record_version": record_version,
        "client_version": client_version,
        "client_version_name": names.TLS_VERSIONS.get(client_version, "unknown"),
        "random": random.hex(),
        "session_id": session_id.hex(),
        "session_id_length": len(session_id),
        "cipher_suites": [
            {"value": c, "hex": f"0x{c:04x}", "name": names.name(names.CIPHER_SUITES, c)}
            for c in ciphers
        ],
        "compression_methods": compression,
        "extensions": extensions,
        "server_name": ext_field(0, "server_name"),
        "supported_groups": [
            {"value": g, "name": names.name(names.GROUPS, g)} for g in groups
        ],
        "ec_point_formats": [
            {"value": f, "name": names.EC_POINT_FORMATS.get(f, "unknown")}
            for f in point_formats
        ],
        "signature_algorithms": [
            {"value": s, "hex": f"0x{s:04x}",
             "name": names.name(names.SIGNATURE_ALGORITHMS, s)}
            for s in sig_algs
        ],
        "alpn": alpn,
        "supported_versions": [
            {"value": v, "name": "GREASE" if is_grease(v)
             else names.TLS_VERSIONS.get(v, f"unknown (0x{v:04x})")}
            for v in versions
        ],
        "key_share": [
            {**k, "name": names.name(names.GROUPS, k["group"])} for k in key_shares
        ],
        "psk_key_exchange_modes": ext_field(45, "modes", []),
        "compress_certificate": [
            names.CERT_COMPRESSION.get(a, str(a))
            for a in ext_field(27, "algorithms", [])
        ],
        "application_settings": (
            ext_field(17613, "protocols") or ext_field(17513, "protocols") or []
        ),
        "trust_anchors": ext_field(0xCA34, "trust_anchors", []),
        "grease": grease,
        "length": len(body) + 4,
        "raw": raw.hex(),
    }
    hello.update(fingerprints(ciphers, ext_types, groups, point_formats,
                              sig_algs, alpn, versions, client_version,
                              has_sni=0 in ext_types))
    return hello


# --------------------------------------------------------------------------
# Fingerprints
# --------------------------------------------------------------------------

def _md5(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()


def _sha12(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def ja3_text(client_version: int, ciphers: list[int], extensions: list[int],
             groups: list[int], point_formats: list[int],
             *, sort_extensions: bool = False) -> str:
    """JA3 string: ``version,ciphers,extensions,groups,point_formats``.

    GREASE values are removed. With ``sort_extensions`` this is JA3N.
    """
    exts = [e for e in extensions if not is_grease(e)]
    if sort_extensions:
        exts = sorted(exts)

    def join(values: list[int]) -> str:
        return "-".join(str(v) for v in values if not is_grease(v))

    return ",".join([str(client_version), join(ciphers), join(exts),
                     join(groups), join(point_formats)])


def _ja4_version(client_version: int, versions: list[int]) -> str:
    real = [v for v in versions if not is_grease(v)]
    v = max(real) if real else client_version
    return {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10",
            0x0300: "s3", 0x0002: "s2", 0xFEFF: "d1", 0xFEFD: "d2",
            0xFEFC: "d3"}.get(v, "00")


def _ja4_alpn(alpn: list[str]) -> str:
    if not alpn or not alpn[0]:
        return "00"
    first = alpn[0]
    a, b = first[0], first[-1]
    if a.isascii() and a.isalnum() and b.isascii() and b.isalnum():
        return a + b
    raw = first.encode("latin-1", "replace").hex()
    return raw[0] + raw[-1]


def ja4(ciphers: list[int], extensions: list[int], sig_algs: list[int],
        alpn: list[str], versions: list[int], client_version: int,
        *, has_sni: bool, transport: str = "t") -> dict[str, str]:
    """Compute ``ja4``, ``ja4_r``, ``ja4_o`` and ``ja4_ro`` (FoxIO JA4)."""
    c = [f"{v:04x}" for v in ciphers if not is_grease(v)]
    e = [f"{v:04x}" for v in extensions if not is_grease(v)]
    s = [f"{v:04x}" for v in sig_algs if not is_grease(v)]

    a = (f"{transport}{_ja4_version(client_version, versions)}"
         f"{'d' if has_sni else 'i'}{min(len(c), 99):02d}{min(len(e), 99):02d}"
         f"{_ja4_alpn(alpn)}")

    def part_c(exts: list[str]) -> str:
        text = ",".join(exts)
        if s:
            text += "_" + ",".join(s)
        return text

    sorted_c = ",".join(sorted(c))
    sorted_e = part_c(sorted(x for x in e if x not in ("0000", "0010")))
    orig_c = ",".join(c)
    orig_e = part_c(e)

    def h(text: str, empty: bool) -> str:
        return "000000000000" if empty else _sha12(text)

    return {
        "ja4": f"{a}_{h(sorted_c, not c)}_{h(sorted_e, not e)}",
        "ja4_r": f"{a}_{sorted_c}_{sorted_e}",
        "ja4_o": f"{a}_{h(orig_c, not c)}_{h(orig_e, not e)}",
        "ja4_ro": f"{a}_{orig_c}_{orig_e}",
    }


def fingerprints(ciphers: list[int], extensions: list[int], groups: list[int],
                 point_formats: list[int], sig_algs: list[int],
                 alpn: list[str], versions: list[int], client_version: int,
                 *, has_sni: bool) -> dict[str, str]:
    """All TLS fingerprints, using browserleaks' field names."""
    j3 = ja3_text(client_version, ciphers, extensions, groups, point_formats)
    j3n = ja3_text(client_version, ciphers, extensions, groups, point_formats,
                   sort_extensions=True)
    out = ja4(ciphers, extensions, sig_algs, alpn, versions, client_version,
              has_sni=has_sni)
    out.update({
        "ja3_hash": _md5(j3), "ja3_text": j3,
        "ja3n_hash": _md5(j3n), "ja3n_text": j3n,
    })
    return out
