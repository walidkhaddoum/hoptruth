#!/usr/bin/env python3
"""Deterministic Gitea-style reverse-proxy-auth desync lab backend.

Returns 200 OK when X-WEBAUTH-USER or Remote-User is supplied, 401 otherwise.
"""

import http.server
import socketserver

MAX_READ_BYTES = 2 * 1024 * 1024


class DesyncHandler(http.server.BaseHTTPRequestHandler):
    def _handle(self, include_body: bool) -> None:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = min(max(int(raw_len), 0), MAX_READ_BYTES)
        except ValueError:
            length = 0
        if length > 0:
            self.rfile.read(length)

        user = (
            self.headers.get("X-WEBAUTH-USER")
            or self.headers.get("Remote-User")
            or ""
        ).strip()
        if user:
            body = b"desync-backend: authenticated via forwarded header\n"
            self.send_response(200)
        else:
            body = b"desync-backend: unauthorized\n"
            self.send_response(401)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if include_body:
            self.wfile.write(body)

    def do_GET(self) -> None:
        self._handle(True)

    def do_HEAD(self) -> None:
        self._handle(False)

    def do_POST(self) -> None:
        self._handle(True)

    def log_message(self, fmt: str, *args: object) -> None:
        return


if __name__ == "__main__":
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer(("0.0.0.0", 80), DesyncHandler) as srv:
        srv.serve_forever()
