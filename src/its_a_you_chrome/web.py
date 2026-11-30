"""Routes and HTML rendering."""

from __future__ import annotations

import html
import json
from typing import Any

from .compare import DIFFER, MATCH, REORDERED, Row, compare
from .db import Store
from .names import is_grease
from .server import Request, Response, build_record

CSS = """
:root { color-scheme: light dark; --bg:#fff; --fg:#1b1b1f; --muted:#6b6b76;
  --line:#e3e3e8; --card:#f7f7f9; --ok:#1a7f37; --okbg:#e6f4ea; --bad:#b42318;
  --badbg:#fdecea; --warn:#9a6700; --warnbg:#fff4d6; --accent:#2457c5; }
@media (prefers-color-scheme: dark) { :root { --bg:#111114; --fg:#e8e8ee;
  --muted:#9a9aa6; --line:#2b2b33; --card:#18181d; --ok:#5ad27a; --okbg:#10291a;
  --bad:#ff8a80; --badbg:#3a1512; --warn:#e3b341; --warnbg:#2e2510;
  --accent:#7aa2ff; } }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--fg);
  font: 14px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; }
header { border-bottom:1px solid var(--line); padding:12px 24px; display:flex;
  gap:24px; align-items:baseline; }
header b { font-size:16px; }
header a { color:var(--accent); text-decoration:none; }
main { padding:16px 24px 48px; max-width:1400px; }
h1 { font-size:20px; margin:8px 0 4px; }
h2 { font-size:16px; margin:28px 0 8px; padding-bottom:4px;
  border-bottom:1px solid var(--line); }
.muted { color:var(--muted); }
code, .mono, td.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size:12.5px; }
table { border-collapse:collapse; width:100%; }
th, td { text-align:left; vertical-align:top; padding:4px 10px 4px 0;
  border-bottom:1px solid var(--line); }
th { font-weight:600; color:var(--muted); font-size:12px; }
td.k { width:220px; color:var(--muted); }
.wrap { word-break:break-all; }
.grease { color:var(--warn); }
.pill { display:inline-block; padding:0 7px; border-radius:9px; font-size:12px;
  font-weight:600; }
.match { background:var(--okbg); color:var(--ok); }
.differ { background:var(--badbg); color:var(--bad); }
.reordered { background:var(--warnbg); color:var(--warn); }
.cmp td { padding-top:6px; padding-bottom:6px; }
.lines { width:100%; }
.lines td { border:0; padding:1px 8px 1px 0; }
.l-same td.v { }
.l-value td.v, .l-changed td.v { background:var(--badbg); }
.l-only_a td.a, .l-only_b td.b { background:var(--badbg); }
.l-moved td.v { background:var(--warnbg); }
.idx { color:var(--muted); width:28px; text-align:right; }
a { color:var(--accent); }
button { font:inherit; padding:4px 12px; }
details pre { white-space:pre-wrap; word-break:break-all; background:var(--card);
  padding:8px; border-radius:6px; }
"""

UI_ROUTES = ("/results", "/compare", "/favicon.ico", "/api/")


def esc(value: Any) -> str:
    return html.escape("" if value is None else str(value))


def page(title: str, body: str) -> bytes:
    return (
        "<!doctype html><html lang=en><head><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1'>"
        f"<title>{esc(title)}</title><style>{CSS}</style></head><body>"
        "<header><b>its-a-you-chrome</b>"
        "<a href='/fingerprint'>My fingerprint</a><a href='/json'>JSON</a>"
        "<a href='/results'>Results</a></header>"
        f"<main>{body}</main></body></html>"
    ).encode()


def kv_table(rows: list[tuple[str, Any]], mono: bool = True) -> str:
    cls = "mono wrap" if mono else "wrap"
    return "<table>" + "".join(
        f"<tr><td class=k>{esc(k)}</td><td class='{cls}'>{v}</td></tr>"
        for k, v in rows) + "</table>"


def _code(value: int, name: str) -> str:
    cls = " class=grease" if is_grease(value) else ""
    return f"<span{cls}>0x{value:04x}</span>"


def coded_table(entries: list[dict[str, Any]], key: str = "value",
                extra: tuple[str, ...] = ()) -> str:
    if not entries:
        return "<p class=muted>none</p>"
    head = "".join(f"<th>{esc(x)}</th>" for x in extra)
    rows = []
    for i, e in enumerate(entries):
        v = e[key]
        cells = "".join(f"<td class=mono>{esc(e.get(x))}</td>" for x in extra)
        cls = " class=grease" if is_grease(v) else ""
        rows.append(f"<tr><td class=idx>{i}</td><td class=mono>{_code(v, '')}"
                    f" <span class=muted>({v})</span></td>"
                    f"<td{cls}>{esc(e.get('name'))}</td>{cells}</tr>")
    return (f"<table><tr><th></th><th>code</th><th>name</th>{head}</tr>"
            + "".join(rows) + "</table>")


def _ext_detail(e: dict[str, Any]) -> str:
    skip = {"type", "name", "length", "data"}
    parts = []
    for k, v in e.items():
        if k in skip:
            continue
        if isinstance(v, list) and v and isinstance(v[0], int):
            v = ", ".join(f"0x{x:04x}" if x > 255 else str(x) for x in v)
        parts.append(f"{k}={v}")
    text = "; ".join(parts)
    if not text and e["data"]:
        text = e["data"] if len(e["data"]) <= 64 else e["data"][:64] + "…"
    return esc(text)


def render_record(r: dict[str, Any], *, current: bool = False) -> bytes:
    t = r.get("tls")
    h2 = r.get("http2")
    http = r["http"]
    out = []
    title = "Your fingerprint" if current else f"Result #{r['id']}"
    out.append(f"<h1>{esc(title)}</h1><p class=muted>#{esc(r['id'])} · "
               f"{esc(r['time'])} · {esc(r['client_ip'])}:{esc(r['client_port'])}"
               f" · connection {esc(r['connection_id'])}, request "
               f"{esc(r['request_on_connection'])} on it · "
               f"<a href='/results/{r['id']}.json'>JSON</a></p>")

    out.append("<h2>Summary</h2>")
    out.append(kv_table([
        ("user_agent", esc(r.get("user_agent"))),
        ("ja4", esc(r.get("ja4"))), ("ja4_r", esc(r.get("ja4_r"))),
        ("ja4_o", esc(r.get("ja4_o"))), ("ja4_ro", esc(r.get("ja4_ro"))),
        ("ja3_hash", esc(r.get("ja3_hash"))), ("ja3_text", esc(r.get("ja3_text"))),
        ("ja3n_hash", esc(r.get("ja3n_hash"))),
        ("ja3n_text", esc(r.get("ja3n_text"))),
        ("akamai_hash", esc(r.get("akamai_hash"))),
        ("akamai_text", esc(r.get("akamai_text"))),
    ]))

    out.append("<h2>HTTP request</h2>")
    out.append(kv_table([("version", esc(http["version"])),
                         ("method", esc(http["method"])),
                         ("path", esc(http["path"])),
                         ("body length", esc(http["body_length"]))]))
    out.append("<h3>Headers, in the order and case received</h3><table>"
               "<tr><th></th><th>name</th><th>value</th></tr>")
    for i, (n, v) in enumerate(http["headers"]):
        out.append(f"<tr><td class=idx>{i}</td><td class=mono>{esc(n)}</td>"
                   f"<td class='mono wrap'>{esc(v)}</td></tr>")
    out.append("</table>")

    if h2:
        out.append("<h2>HTTP/2</h2>")
        pri = h2.get("headers_priority")
        out.append(kv_table([
            ("WINDOW_UPDATE", esc(h2.get("window_update"))),
            ("HEADERS priority", esc(
                f"weight={pri['weight']} (wire {pri['weight_raw']}), "
                f"exclusive={pri['exclusive']}, depends_on={pri['depends_on']}"
                if pri else "none (no PRIORITY flag)")),
            ("stream", esc(h2.get("stream_id"))),
            ("pseudo-header order", esc(", ".join(h2["pseudo_header_order"]))),
        ]))
        out.append("<h3>SETTINGS, in order</h3><table>"
                   "<tr><th></th><th>id</th><th>name</th><th>value</th></tr>")
        for i, s in enumerate(h2["settings"]):
            out.append(f"<tr><td class=idx>{i}</td><td class=mono>{s['id']}</td>"
                       f"<td>{esc(s['name'])}</td><td class=mono>{s['value']}</td></tr>")
        out.append("</table>")
        out.append("<h3>PRIORITY frames</h3>")
        if h2["priority_frames"]:
            out.append("<table><tr><th>stream</th><th>exclusive</th>"
                       "<th>depends on</th><th>weight</th></tr>")
            for f in h2["priority_frames"]:
                out.append(f"<tr><td>{f['stream_id']}</td><td>{f['exclusive']}"
                           f"</td><td>{f['depends_on']}</td><td>{f['weight']}"
                           "</td></tr>")
            out.append("</table>")
        else:
            out.append("<p class=muted>none</p>")
        out.append("<h3>Frames received, in order (up to this request)</h3>"
                   "<table><tr><th></th><th>type</th><th>stream</th>"
                   "<th>flags</th><th>length</th><th>detail</th></tr>")
        for i, f in enumerate(h2["frames"]):
            detail = {k: v for k, v in f.items() if k not in
                      ("type", "type_id", "flags", "stream_id", "length")}
            out.append(f"<tr><td class=idx>{i}</td><td>{esc(f['type'])}</td>"
                       f"<td>{f['stream_id']}</td><td class=mono>0x{f['flags']:02x}"
                       f"</td><td>{f['length']}</td><td class='mono wrap'>"
                       f"{esc(json.dumps(detail) if detail else '')}</td></tr>")
        out.append("</table>")

    if t:
        neg = t.get("negotiated") or {}
        out.append("<h2>TLS ClientHello</h2>")
        out.append(kv_table([
            ("record version", esc(f"0x{t['record_version']:04x}")),
            ("client version", esc(f"0x{t['client_version']:04x} "
                                   f"({t['client_version_name']})")),
            ("server name", esc(t.get("server_name"))),
            ("session id length", esc(t["session_id_length"])),
            ("ALPN", esc(", ".join(t["alpn"]))),
            ("application settings (ALPS)", esc(", ".join(t["application_settings"]))),
            ("certificate compression", esc(", ".join(t["compress_certificate"]))),
            ("psk key exchange modes", esc(t["psk_key_exchange_modes"])),
            ("compression methods", esc(t["compression_methods"])),
            ("ClientHello length", esc(t["length"])),
            ("negotiated", esc(f"{neg.get('version')} {neg.get('cipher')} "
                               f"alpn={neg.get('alpn')}")),
            ("GREASE", esc(", ".join(
                f"{k}: " + " ".join(f"0x{v:04x}" for v in vs)
                for k, vs in t["grease"].items() if vs) or "none")),
        ]))
        out.append("<h3>Supported versions</h3>")
        out.append(coded_table(t["supported_versions"]))
        out.append("<h3>Cipher suites, in order</h3>")
        out.append(coded_table(t["cipher_suites"]))
        out.append("<h3>Extensions, in order</h3><table><tr><th></th><th>type"
                   "</th><th>name</th><th>length</th><th>detail</th></tr>")
        for i, e in enumerate(t["extensions"]):
            cls = " class=grease" if is_grease(e["type"]) else ""
            out.append(f"<tr><td class=idx>{i}</td><td class=mono>{_code(e['type'], '')}"
                       f" <span class=muted>({e['type']})</span></td>"
                       f"<td{cls}>{esc(e['name'])}</td><td>{e['length']}</td>"
                       f"<td class='mono wrap'>{_ext_detail(e)}</td></tr>")
        out.append("</table>")
        out.append("<h3>Supported groups</h3>")
        out.append(coded_table(t["supported_groups"]))
        out.append("<h3>Key shares</h3>")
        out.append(coded_table(t["key_share"], "group", ("length",)))
        out.append("<h3>Signature algorithms</h3>")
        out.append(coded_table(t["signature_algorithms"]))
        out.append("<h3>EC point formats</h3>")
        out.append(esc(", ".join(f"{f['value']} {f['name']}"
                                 for f in t["ec_point_formats"]) or "none"))
        out.append("<details><summary>Raw ClientHello bytes</summary><pre>"
                   f"{esc(t['raw'])}</pre></details>")
    else:
        out.append("<h2>TLS</h2><p class=muted>Plaintext connection, no TLS.</p>")
    return page(title, "".join(out))


def render_list(rows: list[dict[str, Any]], total: int) -> bytes:
    out = [f"<h1>Results</h1><p class=muted>{total} recorded. Pick A and B to "
           "compare.</p>"]
    if total:
        out.append(
            "<form action='/results/clear' method='post' onsubmit=\"return "
            f"confirm('Delete all {total} results? This cannot be undone.')\">"
            "<p><button type=submit>Clear all results</button></p></form>")
    out += ["<form action='/compare' method='get'>"
           "<p><button type=submit>Compare A with B</button></p><table>"
           "<tr><th>A</th><th>B</th><th>#</th><th>time (UTC)</th><th>client IP"
           "</th><th>HTTP</th><th>path</th><th>user-agent</th><th>JA3</th>"
           "<th>JA4</th><th>Akamai</th></tr>"]
    for i, r in enumerate(rows):
        a_checked = " checked" if i == 1 else ""
        b_checked = " checked" if i == 0 else ""
        out.append(
            f"<tr><td><input type=radio name=a value={r['id']}{a_checked}></td>"
            f"<td><input type=radio name=b value={r['id']}{b_checked}></td>"
            f"<td><a href='/results/{r['id']}'>{r['id']}</a></td>"
            f"<td class=mono>{esc(r['created_at'][:23].replace('T', ' '))}</td>"
            f"<td class=mono>{esc(r['client_ip'])}</td>"
            f"<td>{esc(r['http_version'])}</td>"
            f"<td class='mono wrap'>{esc(r['method'])} {esc(r['path'])}</td>"
            f"<td class=wrap>{esc(r['user_agent'])}</td>"
            f"<td class=mono>{esc(r['ja3_hash'])}</td>"
            f"<td class=mono>{esc(r['ja4'])}</td>"
            f"<td class=mono>{esc(r['akamai_hash'])}</td></tr>")
    out.append("</table></form>")
    return page("Results", "".join(out))


def _pill(status: str) -> str:
    text = {MATCH: "match", DIFFER: "differ", REORDERED: "same items, reordered"}
    return f"<span class='pill {status}'>{text.get(status, status)}</span>"


def _render_row(row: Row) -> str:
    if row.lines or isinstance(row.a, list) or isinstance(row.b, list):
        body = ["<table class=lines>"]
        for ln in row.lines:
            cls = ln.status
            ia = "" if ln.index_a is None else ln.index_a
            ib = "" if ln.index_b is None else ln.index_b
            body.append(
                f"<tr class='l-{cls}'><td class=idx>{ia}</td>"
                f"<td class='mono wrap v a' style='width:47%'>"
                f"{esc(ln.a.label) if ln.a else ''}</td><td class=idx>{ib}</td>"
                f"<td class='mono wrap v b' style='width:47%'>"
                f"{esc(ln.b.label) if ln.b else ''}</td></tr>")
        if not row.lines:
            body.append("<tr><td colspan=4 class=muted>empty in both</td></tr>")
        body.append("</table>")
        note = f" <span class=muted>{esc(row.note)}</span>" if row.note else ""
        return (f"<tr><td class=k>{esc(row.label)}<br>{_pill(row.status)}{note}"
                f"</td><td colspan=2>{''.join(body)}</td></tr>")
    return (f"<tr><td class=k>{esc(row.label)}<br>{_pill(row.status)}</td>"
            f"<td class='mono wrap' style='width:40%'>{esc(row.a)}</td>"
            f"<td class='mono wrap' style='width:40%'>{esc(row.b)}</td></tr>")


def render_compare(a: dict[str, Any], b: dict[str, Any]) -> bytes:
    sections = compare(a, b)
    total = sum(len(s.rows) for s in sections)
    matching = sum(1 for s in sections for r in s.rows if r.status == MATCH)
    out = [f"<h1>Compare #{a['id']} and #{b['id']}</h1>"
           f"<p>{matching} of {total} fields match. "
           f"<a href='/compare?a={b['id']}&b={a['id']}'>swap</a></p>"
           "<table class=cmp><tr><th></th>"
           f"<th><a href='/results/{a['id']}'>A: #{a['id']}</a> "
           f"<span class=muted>{esc(a.get('user_agent'))}</span></th>"
           f"<th><a href='/results/{b['id']}'>B: #{b['id']}</a> "
           f"<span class=muted>{esc(b.get('user_agent'))}</span></th></tr>"]
    for s in sections:
        out.append(f"<tr><td colspan=3><h2>{esc(s.title)} {_pill(s.status)}"
                   "</h2></td></tr>")
        out.extend(_render_row(r) for r in s.rows)
    out.append("</table>")
    return page(f"Compare #{a['id']} / #{b['id']}", "".join(out))


def compare_json(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    return {
        "a": a["id"], "b": b["id"],
        "sections": [{
            "title": s.title, "status": s.status,
            "rows": [{"label": r.label, "status": r.status, "note": r.note,
                      "a": r.a, "b": r.b} for r in s.rows],
        } for s in compare(a, b)],
    }


def render_home() -> bytes:
    return page("its-a-you-chrome", (
        "<h1>its-a-you-chrome</h1>"
        "<p>Every request to this server is recorded, except this page, "
        "<code>/results</code>, <code>/compare</code> and <code>/api/</code>.</p>"
        "<ul>"
        "<li><a href='/fingerprint'>/fingerprint</a>: record this request "
        "and show its fingerprint</li>"
        "<li><a href='/json'>/json</a>: record this request and return it "
        "as JSON (so does any other path)</li>"
        "<li><a href='/results'>/results</a>: past results; pick two to "
        "compare</li>"
        "</ul>"))


class App:
    def __init__(self, store: Store) -> None:
        self.store = store

    def handle(self, req: Request) -> Response:
        route = req.route
        if route == "/favicon.ico":
            return Response(204, b"", "image/x-icon")
        if route == "/":
            return Response(200, render_home())
        if route.startswith(UI_ROUTES):
            return self._ui(req, route)
        record = build_record(req)
        self.store.add(record)
        if route == "/fingerprint":
            return Response(200, render_record(record, current=True))
        return _json(record)

    def _ui(self, req: Request, route: str) -> Response:
        if route in ("/results", "/results/"):
            return Response(200, render_list(self.store.list(), self.store.count()))
        if route == "/api/results":
            return _json(self.store.list())
        if route == "/results/clear":
            if req.method != "POST":
                return Response(405, page("Clear", "<h1>Clear</h1><p>Use the "
                                          "button on <a href='/results'>the "
                                          "results page</a>.</p>"),
                                headers=[("Allow", "POST")])
            self.store.clear()
            return Response(303, b"", headers=[("Location", "/results")])
        if route.startswith("/results/"):
            ident = route[len("/results/"):]
            as_json = ident.endswith(".json")
            ident = ident.removesuffix(".json")
            record = self.store.get(int(ident)) if ident.isdigit() else None
            if record is None:
                return Response(404, page("Not found", "<h1>Not found</h1>"))
            return _json(record) if as_json else Response(200, render_record(record))
        if route in ("/compare", "/compare.json"):
            q = req.query
            ra = self.store.get(int(q["a"])) if q.get("a", "").isdigit() else None
            rb = self.store.get(int(q["b"])) if q.get("b", "").isdigit() else None
            if ra is None or rb is None:
                return Response(400, page("Compare", "<h1>Compare</h1><p>Pick two "
                                          "results on <a href='/results'>the results "
                                          "page</a>.</p>"))
            if route == "/compare.json":
                return _json(compare_json(ra, rb))
            return Response(200, render_compare(ra, rb))
        return Response(404, page("Not found", "<h1>Not found</h1>"))


def _json(obj: Any) -> Response:
    return Response(200, (json.dumps(obj, indent=2) + "\n").encode(),
                    "application/json")
