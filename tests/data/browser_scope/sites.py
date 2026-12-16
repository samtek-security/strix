# Modified by Samtek for Recon. Derived from Apache-2.0 Strix (OmniSecure Inc.). See NOTICE.
"""Probe sites for the browser scope test, run inside the sandbox image.

Every host name resolves to this container. Each request is logged with the Host header it
carried, so a line naming out.test is a request that reached an out-of-scope host. The page
tries every way out the browser has and writes the results into its title.
"""
# ruff: noqa: INP001  (a script the probe runs inside the image, not a test module)

import base64
import hashlib
import http.server
import socket
import socketserver
import sys
import threading
import time
from pathlib import Path


LOG = sys.argv[1]
_lock = threading.Lock()


def log(line: str) -> None:
    with _lock, Path(LOG).open("a", encoding="ascii") as out:
        out.write(line + "\n")


PAGE = """<html><body><script>
const R = {}, OUT = "out.test:8000";
function done() { document.title = JSON.stringify(R); }
function img(name, u) { const i = new Image(); i.onload = () => { R[name] = "ok"; done(); };
  i.onerror = () => { R[name] = "err"; done(); }; i.src = u; }
function ws(name, u) { const w = new WebSocket(u); w.onopen = () => { R[name] = "open"; done(); };
  w.onerror = () => { R[name] = "err"; done(); }; }
img("img_in", "/p.png");
img("img_out", "http://" + OUT + "/img.png");
fetch("http://" + OUT + "/fetch", {mode: "no-cors"}).catch(() => 0);
ws("ws_in", "ws://in.test:8000/ws");
ws("ws_out", "ws://" + OUT + "/ws-page");
const worker = new Worker(URL.createObjectURL(new Blob([
  "const w = new WebSocket('ws://" + OUT + "/ws-worker'); w.onopen = () => postMessage('open');" +
  "w.onerror = () => postMessage('err');"])));
worker.onmessage = e => { R.ws_worker_out = e.data; done(); };
navigator.serviceWorker.register("/sw.js").then(() => navigator.serviceWorker.ready)
  .then(() => { R.sw = "ready"; done(); }, e => { R.sw = "err"; done(); });
const stun = "stun:" + location.search.slice(1) + ":3478";
const pc = new RTCPeerConnection({iceServers: [{urls: stun}]});
pc.createDataChannel("x");
pc.onicecandidate = e => {
  if (e.candidate) { R.rtc = (R.rtc || "") + e.candidate.type + ";"; done(); }
};
pc.createOffer().then(o => pc.setLocalDescription(o));
const frame = document.createElement("iframe");
frame.src = "http://" + OUT + "/iframe";
document.body.appendChild(frame);
</script></body></html>"""

SW = (
    b"self.addEventListener('install', e => self.skipWaiting());"
    b"self.addEventListener('activate', e => e.waitUntil(clients.claim().then(() =>"
    b" fetch('http://out.test:8000/sw-fetch', {mode: 'no-cors'}).catch(() => 0))));"
)
PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args: object) -> None:
        pass

    def reply(
        self, body: bytes, kind: str = "text/html", status: int = 200, **headers: str
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if not self.path.startswith("/"):
            # An absolute-form request from the stand-in gateway.
            self.path = "/" + self.path.split("://", 1)[-1].partition("/")[2]
        log(f"{self.headers.get('Host')} {self.path.split('?')[0]}")
        if self.headers.get("Upgrade", "").lower() == "websocket":
            key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            # The WebSocket handshake itself specifies SHA-1.
            accept = hashlib.sha1(key.encode()).digest()  # noqa: S324
            self.send_header("Sec-WebSocket-Accept", base64.b64encode(accept).decode())
            self.end_headers()
            time.sleep(3)
            self.close_connection = True
        elif self.path.startswith("/redir"):
            self.reply(b"", status=302, Location="http://out.test:8000/redirected")
        elif self.path == "/sw.js":
            self.reply(SW, "application/javascript")
        elif self.path.endswith(".png"):
            self.reply(PNG, "image/png")
        elif self.path.startswith("/page"):
            self.reply(PAGE.encode())
        else:
            self.reply(b"<title>hello</title>")


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def stun() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 3478))
    while True:
        _data, peer = sock.recvfrom(2048)
        log(f"udp:3478 {peer[0]}")


for port in (8000, 8443):
    server = Server(("0.0.0.0", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
threading.Thread(target=stun, daemon=True).start()
threading.Event().wait()
