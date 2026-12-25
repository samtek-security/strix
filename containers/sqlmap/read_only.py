"""Added by Samtek: sqlmap may only send requests that read. Called where it sends one."""
# ruff: noqa: INP001  (copied into the installed sqlmap, not a package module)

import os
import sys
from urllib.parse import parse_qsl, urlsplit


REFUSED = """
[!] sqlmap in this image only sends GET and HEAD, without a body: its tests can change or delete
every row of a table. Test an address that writes by hand: one field, on a record this run created,
one quote inside a word (zq7'zq7) against two (zq7''zq7). No quote at the end, no AND, no OR, no
comment, no delay. A difference is a lead, not a proof. For anything else file a lead that was not
tested, with the reason.
Refused: {why}
"""


def require_read(url, headers, bodies, *methods):
    writing = [
        str(method) for method in methods if method and str(method).upper() not in ("GET", "HEAD")
    ]
    names = [
        name.decode("latin-1") if isinstance(name, bytes) else str(name) for name in headers or ()
    ]
    override = ["the header " + name for name in names if "method" in name.lower()]
    # Some frameworks take the method from this field, and PHP reads "_method[]" as it too.
    for name, value in parse_qsl(urlsplit(str(url)).query, keep_blank_values=True):
        if name.split("[")[0].strip().lower() == "_method" and value.upper() not in ("GET", "HEAD"):
            override.append("the parameter _method=" + value)
    if any(body is not None for body in bodies):
        stop("a request with a body")
    if writing or override:
        stop("the method " + writing[0] if writing else override[0])


def stop(why):
    # Not an exception: sqlmap catches those, retries and carries on in its other threads.
    sys.stderr.write(REFUSED.format(why=why))
    sys.stderr.flush()
    sys.stdout.flush()
    os._exit(2)
