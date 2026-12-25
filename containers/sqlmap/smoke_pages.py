"""For tool-smoke.sh: one page redirects to an action, one looks open behind a firewall."""
# ruff: noqa: INP001  (a standalone script, not a package module)

from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus


ERROR = b"You have an error in your SQL syntax; check the manual for your MySQL server version"


class Page(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        sent = unquote_plus(self.path)
        if self.path.startswith("/old"):
            self._answer(302, b"", Location="/delete?id=1")
        elif self.path.startswith("/firewall") and (" AND " in sent or "<" in sent):
            self._answer(403, b"Attention Required! | Cloudflare", Server="cloudflare")
        elif self.path.startswith("/firewall") and any(sign in sent for sign in "'\"()"):
            self._answer(200, ERROR)
        else:
            self._answer(200, b"hello")

    def _answer(self, status: int, body: bytes, **headers: str) -> None:
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


HTTPServer(("127.0.0.1", 8098), Page).serve_forever()
