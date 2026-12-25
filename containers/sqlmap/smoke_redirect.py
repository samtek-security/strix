"""For tool-smoke.sh: a page that redirects to an address which names an action."""
# ruff: noqa: INP001  (a standalone script, not a package module)

from http.server import BaseHTTPRequestHandler, HTTPServer


class Page(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path.startswith("/old"):
            self.send_response(302)
            self.send_header("Location", "/delete?id=1")
        else:
            self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()


HTTPServer(("127.0.0.1", 8098), Page).serve_forever()
