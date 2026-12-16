# its-a-you-chrome

<p align="center">
  <img src="https://raw.githubusercontent.com/bertrandom/its-a-you-chrome/main/assets/chrome.jpg" alt="A cartoon web server holds up a mirror to a Chrome logo in a red cap and overalls and says &quot;It's-a you, Chrome!&quot; in a pixel-art desert with a T-rex and pterodactyls" width="830">
</p>

A local server that records every request it gets and echoes back the
request's network fingerprint, like [browserleaks.com/tls](https://browserleaks.com/tls)
and [tls.browserleaks.com/json](https://tls.browserleaks.com/json). It was
built to check that [`its-a-me-chrome`](https://github.com/bertrandom/its-a-me-chrome) really looks like
Chrome on the wire, so every ordered detail is recorded exactly as sent.

* **TLS ClientHello**: record and client version, cipher suites, extensions
  in wire order (with parsed bodies), supported groups, key shares, EC point
  formats, signature algorithms, ALPN, ALPS, supported versions, certificate
  compression, ECH, and every GREASE value with where it appeared. Plus
  JA3 / JA3N (text and MD5) and JA4 (`ja4`, `ja4_r`, `ja4_o`, `ja4_ro`).
* **HTTP/2**: SETTINGS in order, the connection WINDOW_UPDATE, PRIORITY
  frames, the HEADERS-frame priority (weight, exclusive flag, dependency),
  pseudo-header order, every frame received up to the request, and the Akamai
  fingerprint (text and MD5).
* **HTTP**: method, path, headers in the exact order and case received,
  user-agent, client IP. HTTP/1.1 is supported for clients without h2.

Results are saved to SQLite and can be browsed and compared field by field.

## Run it

```bash
uv run its-a-you-chrome
```

It listens on `https://localhost:8443` (127.0.0.1 and ::1). On first start it
creates `./data/localhost.crt` / `localhost.key` (self-signed, valid for
`localhost`, `127.0.0.1` and `::1`) and `./data/results.db`.

Options: `--port 9443`, `--host 0.0.0.0` (repeatable; needed to record clients
on other machines), `--data-dir PATH`, `-v`.

To serve a real certificate instead (e.g. a Let's Encrypt wildcard), pass
`--cert fullchain.pem --key privkey.pem`. The server does the TLS handshake
itself, so don't put a proxy like nginx in front of it: the proxy would do
the handshake and the server would record the proxy's ClientHello instead of
the client's. [`deploy/`](deploy) has the systemd unit and certbot hook used
for `https://itsayou.smittn.com:8443` on nuke.

The same port also accepts plaintext: `http://localhost:8443/json` (HTTP/1.1)
and HTTP/2 with prior knowledge (`curl --http2-prior-knowledge`).

## Endpoints

| path | what |
|---|---|
| `/` | home page with links to the pages below (not recorded) |
| `/fingerprint` | records the request and shows its fingerprint as HTML |
| `/json` | records the request and returns it as JSON |
| any other path | records the request and returns JSON (e.g. `/image.png`) |
| `/results` | list of past results; pick A and B to compare, or clear them all |
| `POST /results/clear` | deletes every result (ids restart at 1) |
| `/results/<id>` / `/results/<id>.json` | one stored result |
| `/compare?a=<id>&b=<id>` / `/compare.json?...` | field-by-field comparison |
| `/api/results` | the result list as JSON |

`/`, `/results*`, `/compare*`, `/api/*` and `/favicon.ico` are not recorded.

The top-level JSON keys use browserleaks' names (`user_agent`, `ja4`,
`ja4_r`, `ja4_o`, `ja4_ro`, `ja3_hash`, `ja3_text`, `ja3n_hash`,
`ja3n_text`, `akamai_hash`, `akamai_text`), followed by `tls`, `http2` and
`http` with the full detail. In `http2`, `weight` is the real weight
(1–256); `weight_raw` is the byte on the wire (weight − 1).

## Capturing clients

```bash
curl -k https://localhost:8443/json
```

```bash
curl -k --http1.1 https://localhost:8443/json
```

```bash
python3 -c "import ssl,urllib.request;print(urllib.request.urlopen('https://localhost:8443/json',context=ssl._create_unverified_context()).read().decode())"
```

```bash
uv run --with requests python -c "import requests;print(requests.get('https://localhost:8443/json',verify=False).text)"
```

its-a-me-chrome (run from `~/code/its-a-me-chrome`):

```bash
uv run python examples/request.py https://localhost:8443/json --insecure
```

```bash
uv run python examples/request.py https://localhost:8443/json --insecure --context document
```

Real Chrome: open `https://localhost:8443/fingerprint`, click through the certificate
warning (Advanced → Proceed), and the page shows your fingerprint. To skip
the warning, enable `chrome://flags/#allow-insecure-localhost`. For a
scripted capture, headless Chrome has the same TLS and HTTP/2 stack (only the
UA says `HeadlessChrome`):

```bash
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --headless=new --user-data-dir=/tmp/fp-chrome --ignore-certificate-errors --dump-dom https://localhost:8443/fingerprint
```

Then open `/results`, pick the Chrome result as A and the its-a-me-chrome
result as B, and press **Compare**.

## Reading the compare view

Each field is marked **match**, **differ**, or **same items, reordered**.
Ordered lists (cipher suites, extensions, groups, signature algorithms,
SETTINGS, pseudo-headers, headers) are shown side by side with their
positions. When items are added or missing, the lists are aligned so one
extra header shows up as one line rather than shifting everything below it.
Headers are compared by name (case-sensitive), then by value.

GREASE values are compared as `GREASE`, because clients pick new ones for
every connection. Chrome also shuffles its TLS extension order on every
connection, so two real Chrome captures differ in JA3 and `ja4_o` and show
extensions as "same items, reordered". JA3N, `ja4` and `ja4_r` stay the same.

## Things to know

* TLS and HTTP/2 SETTINGS are per connection. A second request on a reused
  connection repeats them; `connection_id` and `request_on_connection` tell
  you which is which. The Akamai PRIORITY field only counts PRIORITY frames
  sent before the first HEADERS frame.
* The server issues no session tickets, so clients never resume and every
  ClientHello is a full one (no `pre_shared_key` extension).
* If a client's key share doesn't fit and the server asks again
  (HelloRetryRequest), the first ClientHello is the one recorded.
* TLS 1.0 and weak ciphers are allowed so old clients can still be recorded.

## How it works

Python's `ssl` module doesn't expose the ClientHello, so the server reads raw
TLS records from the socket until the ClientHello is complete
(`tls.record_layer_needed`). It parses them (`tls.parse_client_hello`), then
feeds the same bytes into an `ssl.SSLObject` through a `MemoryBIO` to finish
the handshake. Decrypted HTTP/2 bytes go first to `http2.FrameRecorder`,
which parses frames and decodes HPACK itself, and only then to the `h2`
library, which handles the protocol. HTTP/1.1 is parsed by hand to keep the
header case.

| module | role |
|---|---|
| `tls.py` | ClientHello parser, JA3/JA3N/JA4 |
| `http2.py` | HTTP/2 frame recorder, Akamai fingerprint |
| `server.py` | asyncio server: TLS via MemoryBIO, HTTP/1.1, HTTP/2 |
| `web.py` | routes and HTML |
| `compare.py` | field-by-field comparison |
| `db.py` | SQLite storage |
| `names.py` | IANA names for TLS code points |

## Tests

```bash
uv run pytest
```

`tests/fixtures` holds real ClientHellos captured from curl 8.7.1 (macOS),
headless Chrome 158 and its-a-me-chrome. The curl test checks every
fingerprint against the values tls.browserleaks.com reported for the same
curl. The JA4 code is also checked against the FoxIO specification's worked
example. The HTTP/2 tests build frames by hand, covering padding,
CONTINUATION, PRIORITY frames and byte-by-byte delivery. `test_server.py`
runs the server and talks to it over HTTPS with HTTP/1.1, over HTTP/2, and
over plaintext.
