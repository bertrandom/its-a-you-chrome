"""Command line entry point: ``uv run its-a-you-chrome``."""

from __future__ import annotations

import argparse
import asyncio
import logging
import ssl
import warnings
from pathlib import Path

from .certs import ensure_certificate
from .db import Store
from .server import FingerprintServer
from .web import App


def make_ssl_context(cert: Path, key: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    with warnings.catch_warnings():  # TLSv1 is deprecated; we still record it
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    # No session tickets: every connection does a full handshake, so clients
    # never add pre_shared_key and the recorded ClientHello stays comparable.
    ctx.options |= ssl.OP_NO_TICKET
    ctx.num_tickets = 0
    try:  # let old clients (TLS 1.0, plain RSA) still connect and be recorded
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return ctx


async def run(host: list[str], port: int, data_dir: Path,
              cert: Path | None = None, key: Path | None = None) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    if cert is None:
        cert, key = ensure_certificate(data_dir)
    store = Store(data_dir / "results.db")
    server = FingerprintServer(App(store), make_ssl_context(cert, key))
    srv = await asyncio.start_server(server.handle, host=host, port=port,
                                     reuse_address=True)
    names = ", ".join(f"{s.getsockname()[0]}:{s.getsockname()[1]}"
                      for s in srv.sockets)
    logging.getLogger("its_a_you_chrome").info(
        "listening on %s (TLS and plaintext on the same port)\n"
        "  open  https://localhost:%d/          (HTML)\n"
        "        https://localhost:%d/json      (JSON)\n"
        "        https://localhost:%d/results   (history and compare)\n"
        "  cert  %s\n"
        "  data  %s", names, port, port, port, cert, data_dir.resolve())
    async with srv:
        await srv.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="its-a-you-chrome",
        description="Record each request and echo back its TLS / HTTP/2 / "
                    "HTTP fingerprint.")
    parser.add_argument("--host", action="append", default=None,
                        help="address to listen on (repeatable; default "
                             "127.0.0.1 and ::1; use 0.0.0.0 for all)")
    parser.add_argument("--port", type=int, default=8443,
                        help="port (default 8443)")
    parser.add_argument("--data-dir", type=Path, default=Path("data"),
                        help="where the certificate and results.db live "
                             "(default ./data)")
    parser.add_argument("--cert", type=Path, default=None,
                        help="PEM certificate chain to serve (e.g. a Let's "
                             "Encrypt fullchain.pem); default: a self-signed "
                             "localhost certificate in --data-dir")
    parser.add_argument("--key", type=Path, default=None,
                        help="PEM private key for --cert")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()
    if (args.cert is None) != (args.key is None):
        parser.error("--cert and --key go together")
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(message)s", datefmt="%H:%M:%S")
    try:
        asyncio.run(run(args.host or ["127.0.0.1", "::1"], args.port,
                        args.data_dir, args.cert, args.key))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
